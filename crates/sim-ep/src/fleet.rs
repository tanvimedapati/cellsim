use crate::agent::{
    now_s, Agent, AgentError, PeerPlan, RenewPlan, Settings as AgentSettings, Stats,
};
use crate::identity::new_identity;
use crate::link::{Link, LinkError};
use crate::peers;
use crate::recorder::{self, Recorder, Row};
use crate::store::{self, Saved};
use common::client::HttpClient;
use common::config::{Retry, Settings};
use common::metrics::Meter;
use common::pki::{read, CA_CERT, EPM_NAME, POLICY_PUB};
use common::tls;
use eki_stub::seed;
use eki_stub::source::{KeySource, SeedSource, EP_ROLE};
use proto::ep::{Device, RegisterReply, RegisterRequest};
use proto::error::{ErrorCode, ErrorReply};
use serde::Serialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const FLEET_DIR: &str = "fleet";
const STEP_WAIT: Duration = Duration::from_secs(30);
const REGISTER_PATH: &str = "/v1/register";
const OS: &str = "linux";
const AGENT_VER: &str = "sim-0.1";
const HOST: &str = "sim-fleet";
const SALT: u64 = 0x9E37_79B9_7F4A_7C15;
const MIX_A: u64 = 0xBF58_476D_1CE4_E5B9;
const MIX_B: u64 = 0x94D0_49BB_1331_11EB;
const SHIFT_A: u32 = 30;
const SHIFT_B: u32 = 27;
const SHIFT_C: u32 = 31;
const FRACTION_BITS: u32 = 53;
const SHOWN_DEAD: usize = 20;
const SPREAD_KEY: u64 = 0x5eed_0002;

#[derive(Clone)]
pub struct Plan {
    pub count: usize,
    pub dir: PathBuf,
    pub addr: SocketAddr,
    pub ca: Vec<u8>,
    pub tokens: Vec<String>,
    pub seed: Vec<u8>,
    pub threshold: u32,
    pub step_wait: Duration,
    pub auth_every: Option<Duration>,
    pub run_for: Duration,
    pub ramp_per_s: u32,
    pub start_delay_max: Duration,
    pub policy_pub: String,
    pub peers: Option<PeerTiming>,
    pub renew_fraction: Option<f64>,
    pub pull: bool,
    pub retry: Retry,
    pub slots: bool,
}

#[derive(Clone)]
pub struct PeerTiming {
    pub at: Duration,
    pub spread: Duration,
    pub every: Duration,
    pub remote_count: usize,
    pub cross_share: f64,
}

#[derive(Default)]
pub struct Live {
    pub started: AtomicU64,
    pub connected: AtomicU64,
    pub dead: AtomicU64,
    pub acked: Arc<AtomicU64>,
    pub suspended: Arc<AtomicU64>,
}

impl Live {
    pub fn counts(&self) -> [(&'static str, u64); 5] {
        [
            ("policy_acked", self.acked.load(Ordering::Relaxed)),
            ("suspended", self.suspended.load(Ordering::Relaxed)),
            ("started", self.started.load(Ordering::Relaxed)),
            ("connected", self.connected.load(Ordering::Relaxed)),
            ("dead", self.dead.load(Ordering::Relaxed)),
        ]
    }

    pub fn publish(&self, meter: &Meter) {
        for (state, n) in self.counts() {
            meter.endpoints(state, n as f64);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Results {
    pub endpoints: usize,
    pub registered: usize,
    pub reused: usize,
    pub dead: usize,
    pub dead_sample: Vec<String>,
    pub auth_ok: u64,
    pub auth_failed: u64,
    pub error_rate: f64,
    pub out_of_keys: u64,
    pub keysets: u64,
    pub keysets_min: u64,
    pub policy_acks: u64,
    pub policy_rejected: u64,
    pub last_ack_ms: Option<u64>,
    pub suspended: usize,
    pub refused_after: usize,
    pub last_suspended_ms: Option<u64>,
    pub peer_lookups: u64,
    pub peer_allowed_ok: u64,
    pub peer_denied_ok: u64,
    pub peer_wrong: u64,
    pub peer_skipped: u64,
    pub peer_cross: u64,
    pub peer_cross_allowed_ok: u64,
    pub peer_cross_denied_ok: u64,
    pub cert_due: u64,
    pub renewed: u64,
    pub renewed_in_time: u64,
    pub renew_failed: u64,
    pub expired_in_run: u64,
    pub survived_expiry: u64,
    pub rows: Vec<Row>,
}

struct Outcome {
    registered: bool,
    error: Option<String>,
    stats: Stats,
    rec: Recorder,
    refused_after: bool,
    cert_due: bool,
    expired_in_run: bool,
    survived_expiry: bool,
    renewed_in_time: bool,
}

fn cert_window(cert_pem: &str) -> Option<(u64, u64)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
    let v = cert.validity();
    Some((
        u64::try_from(v.not_before.timestamp()).ok()?,
        u64::try_from(v.not_after.timestamp()).ok()?,
    ))
}

pub fn unit(n: u64) -> f64 {
    let mut z = n.wrapping_mul(SALT).wrapping_add(SALT);
    z = (z ^ (z >> SHIFT_A)).wrapping_mul(MIX_A);
    z = (z ^ (z >> SHIFT_B)).wrapping_mul(MIX_B);
    z ^= z >> SHIFT_C;
    (z >> (u64::BITS - FRACTION_BITS)) as f64 / (1u64 << FRACTION_BITS) as f64
}

pub fn start_offset(n: usize, ramp_per_s: u32, delay_max: Duration) -> Duration {
    let ramp = Duration::from_secs_f64(n as f64 / f64::from(ramp_per_s.max(1)));
    ramp + delay_max.mul_f64(unit(n as u64))
}

pub async fn register(plan: &Plan, token: &str) -> Result<Saved, ErrorReply> {
    let down = |why: String| ErrorReply::new(ErrorCode::UpstreamUnavailable, why);
    let ident = new_identity().map_err(|e| down(e.to_string()))?;
    let cfg = tls::client_config(&plan.ca, None).map_err(|e| down(format!("{e:?}")))?;
    let http = HttpClient::tls(plan.addr, cfg, EPM_NAME, plan.step_wait)
        .map_err(|e| down(format!("{e:?}")))?;
    let req = RegisterRequest {
        token: token.to_string(),
        csr: ident.csr_pem.clone(),
        device: Device {
            os: OS.into(),
            agent_ver: AGENT_VER.into(),
            host: HOST.into(),
        },
    };
    let reply: RegisterReply = http
        .call(REGISTER_PATH, &req)
        .await
        .map_err(|f| f.into_reply())?;
    Ok(Saved {
        ep_id: reply.ep_id,
        tenant: reply.tenant,
        cert_pem: reply.client_cert,
        key_pem: ident.key_pem,
    })
}

pub async fn identity(plan: &Plan, n: usize, rec: &mut Recorder) -> Result<(Saved, bool), String> {
    if let Some(saved) = store::load(&plan.dir, n) {
        return Ok((saved, false));
    }
    let token = plan
        .tokens
        .get(n)
        .ok_or_else(|| format!("no token for endpoint {n}"))?;
    let started = Instant::now();
    let out = register(plan, token).await;
    rec.record(recorder::REGISTER, started.elapsed(), out.is_ok());
    let saved = out.map_err(|r| format!("register: {r:?}"))?;
    store::save(&plan.dir, n, &saved).map_err(|e| e.to_string())?;
    Ok((saved, true))
}

async fn one(plan: Arc<Plan>, n: usize, start: Instant, end: Instant, live: Arc<Live>) -> Outcome {
    let mut out = Outcome {
        registered: false,
        error: None,
        stats: Stats::default(),
        rec: Recorder::default(),
        refused_after: false,
        cert_due: false,
        expired_in_run: false,
        survived_expiry: false,
        renewed_in_time: false,
    };
    tokio::time::sleep_until(start).await;
    live.started.fetch_add(1, Ordering::Relaxed);
    let result = session(&plan, n, end, &live, &mut out).await;
    if let Err(e) = result {
        out.error = Some(format!("ep {n}: {e}"));
        live.dead.fetch_add(1, Ordering::Relaxed);
    }
    out
}

pub fn settings_for(plan: &Plan, ep_id: &str) -> AgentSettings {
    AgentSettings {
        kek: SeedSource::new(&plan.seed).kek(EP_ROLE, ep_id),
        ep_id: ep_id.to_string(),
        threshold: plan.threshold,
        step_wait: plan.step_wait,
        auth_every: plan.auth_every,
        policy_pub: plan.policy_pub.clone(),
        peer: None,
        renew: None,
        retry: plan.retry.clone(),
        slots: plan.slots,
    }
}

async fn refused_again(plan: &Plan, saved: &Saved) -> bool {
    let pair = (saved.cert_pem.as_bytes(), saved.key_pem.as_bytes());
    let Ok(cfg) = tls::client_config(&plan.ca, Some(pair)) else {
        return false;
    };
    let Ok(link) = open_link(plan, cfg).await else {
        return false;
    };
    let mut agent = Agent::new(settings_for(plan, &saved.ep_id), link);
    matches!(
        agent.hello().await,
        Err(AgentError::Refused(ErrorCode::Suspended))
    )
}

async fn session(
    plan: &Plan,
    n: usize,
    end: Instant,
    live: &Live,
    out: &mut Outcome,
) -> Result<(), String> {
    let (mut saved, fresh) = identity(plan, n, &mut out.rec).await?;
    out.registered = fresh;
    let pair = (saved.cert_pem.as_bytes(), saved.key_pem.as_bytes());
    let cfg = tls::client_config(&plan.ca, Some(pair)).map_err(|e| format!("{e:?}"))?;
    let link = open_link(plan, cfg).await.map_err(|e| e.to_string())?;
    let mut settings = settings_for(plan, &saved.ep_id);
    settings.peer = plan.peers.as_ref().map(|t| {
        let far = peers::choose(n, plan.count, t.remote_count, t.cross_share);
        PeerPlan {
            first: t.at + t.spread.mul_f64(unit(n as u64 ^ SPREAD_KEY)),
            every: t.every,
            dir: plan.dir.clone(),
            far,
            expect_allow: peers::expect_allow(n, far.index()),
        }
    });
    let left_s = end.saturating_duration_since(Instant::now()).as_secs();
    let window = cert_window(&saved.cert_pem);
    settings.renew = plan
        .renew_fraction
        .zip(window)
        .map(|(f, (from, to))| RenewPlan {
            at_s: from + ((to - from) as f64 * f) as u64,
            not_after_s: to,
            period_s: ((to - from) as f64 * f) as u64,
        });
    let expiry = window.map(|w| w.1);
    out.cert_due = settings.renew.is_some_and(|r| r.at_s <= now_s() + left_s);
    out.expired_in_run = expiry.is_some_and(|e| e <= now_s() + left_s);
    let mut agent = Agent::new(settings, link);
    agent.on_ack = Some(live.acked.clone());
    agent.on_suspend = Some(live.suspended.clone());
    live.connected.fetch_add(1, Ordering::Relaxed);
    let ran = agent.run_until(end).await;
    live.connected.fetch_sub(1, Ordering::Relaxed);
    out.stats = agent.stats.clone();
    out.rec.merge(std::mem::take(&mut agent.rec));
    out.survived_expiry = out.expired_in_run && ran.is_ok();
    if let Some(r) = agent.renewed.clone() {
        out.renewed_in_time = expiry.is_some_and(|e| r.not_after_s > e)
            && agent
                .stats
                .renewed_at_s
                .is_some_and(|t| expiry.is_some_and(|e| t < e));
        saved.cert_pem = r.cert_pem;
        saved.key_pem = r.key_pem;
        store::save(&plan.dir, n, &saved).map_err(|e| e.to_string())?;
    }
    if agent.suspended() {
        out.refused_after = refused_again(plan, &saved).await;
        return Ok(());
    }
    ran.map_err(|e| e.to_string())
}

pub async fn open_link(
    plan: &Plan,
    cfg: Arc<tokio_rustls::rustls::ClientConfig>,
) -> Result<Link, LinkError> {
    if plan.pull {
        return Ok(Link::open_pull(plan.addr, cfg, EPM_NAME, plan.ca.clone()));
    }
    Link::open(plan.addr, cfg, EPM_NAME, plan.step_wait).await
}

pub fn policy_pub(cfg: &Settings) -> String {
    read(Path::new(&cfg.tls.dir), POLICY_PUB)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map_or_else(String::new, |s| s.trim().to_string())
}

pub fn plan_from_config(
    cfg: &Settings,
    addr: SocketAddr,
    tokens: Vec<String>,
    count: usize,
    run_for: Duration,
    auth_every: Option<Duration>,
) -> Result<Plan, Box<dyn std::error::Error>> {
    let data = Path::new(&cfg.run.data_dir);
    Ok(Plan {
        count,
        dir: data.join(FLEET_DIR),
        addr,
        ca: read(Path::new(&cfg.tls.dir), CA_CERT)?,
        tokens,
        seed: seed::load_or_create(data)?,
        threshold: cfg.keys.threshold,
        step_wait: STEP_WAIT,
        auth_every,
        run_for,
        ramp_per_s: cfg.fleet.ramp_per_s,
        start_delay_max: Duration::from_secs(cfg.fleet.start_delay_max_s),
        policy_pub: policy_pub(cfg),
        peers: Some(PeerTiming {
            at: Duration::from_secs(cfg.checks.peer_at_s),
            spread: Duration::from_secs(cfg.checks.peer_spread_s),
            every: Duration::from_secs(cfg.checks.peer_every_s),
            remote_count: cfg.remote.endpoints as usize,
            cross_share: cfg.checks.peer_cross_share,
        }),
        renew_fraction: Some(cfg.cert.renew_fraction),
        pull: cfg.session.pull(),
        retry: cfg.retry.clone(),
        slots: cfg.auth.slots,
    })
}

pub async fn run(plan: Arc<Plan>, live: Arc<Live>) -> Results {
    let begin = Instant::now();
    let end = begin + plan.run_for;
    let tasks: Vec<_> = (0..plan.count)
        .map(|n| {
            let at = begin + start_offset(n, plan.ramp_per_s, plan.start_delay_max);
            tokio::spawn(one(plan.clone(), n, at, end, live.clone()))
        })
        .collect();
    let mut rec = Recorder::default();
    let mut res = Results {
        endpoints: plan.count,
        registered: 0,
        reused: 0,
        dead: 0,
        dead_sample: Vec::new(),
        auth_ok: 0,
        auth_failed: 0,
        error_rate: 0.0,
        out_of_keys: 0,
        keysets: 0,
        keysets_min: u64::MAX,
        policy_acks: 0,
        policy_rejected: 0,
        last_ack_ms: None,
        suspended: 0,
        refused_after: 0,
        last_suspended_ms: None,
        peer_lookups: 0,
        peer_allowed_ok: 0,
        peer_denied_ok: 0,
        peer_wrong: 0,
        peer_skipped: 0,
        peer_cross: 0,
        peer_cross_allowed_ok: 0,
        peer_cross_denied_ok: 0,
        cert_due: 0,
        renewed: 0,
        renewed_in_time: 0,
        renew_failed: 0,
        expired_in_run: 0,
        survived_expiry: 0,
        rows: Vec::new(),
    };
    for t in tasks {
        let Ok(o) = t.await else {
            res.dead += 1;
            continue;
        };
        if o.registered {
            res.registered += 1;
        } else {
            res.reused += 1;
        }
        if let Some(e) = o.error {
            res.dead += 1;
            if res.dead_sample.len() < SHOWN_DEAD {
                res.dead_sample.push(e);
            }
        }
        res.auth_ok += o.stats.ok;
        res.auth_failed += o.stats.failed;
        res.out_of_keys += o.stats.out_of_keys;
        res.keysets += o.stats.keysets;
        res.keysets_min = res.keysets_min.min(o.stats.keysets);
        res.policy_acks += o.stats.policy_acks;
        res.policy_rejected += o.stats.policy_rejected;
        res.last_ack_ms = res.last_ack_ms.max(o.stats.last_ack_ms);
        if o.stats.suspended_at_ms.is_some() {
            res.suspended += 1;
            res.last_suspended_ms = res.last_suspended_ms.max(o.stats.suspended_at_ms);
        }
        res.peer_lookups += o.stats.peer_lookups;
        res.peer_allowed_ok += o.stats.peer_allowed_ok;
        res.peer_denied_ok += o.stats.peer_denied_ok;
        res.peer_wrong += o.stats.peer_wrong;
        res.peer_skipped += o.stats.peer_skipped;
        res.peer_cross += o.stats.peer_cross;
        res.peer_cross_allowed_ok += o.stats.peer_cross_allowed_ok;
        res.peer_cross_denied_ok += o.stats.peer_cross_denied_ok;
        res.renewed += o.stats.renewed;
        res.renew_failed += o.stats.renew_failed;
        res.cert_due += u64::from(o.cert_due);
        res.renewed_in_time += u64::from(o.renewed_in_time);
        res.expired_in_run += u64::from(o.expired_in_run);
        res.survived_expiry += u64::from(o.survived_expiry);
        if o.refused_after {
            res.refused_after += 1;
        }
        rec.merge(o.rec);
    }
    let total = res.auth_ok + res.auth_failed;
    res.error_rate = if total == 0 {
        0.0
    } else {
        res.auth_failed as f64 / total as f64
    };
    if res.keysets_min == u64::MAX {
        res.keysets_min = 0;
    }
    res.rows = rec.rows();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: Duration = Duration::from_secs(10);

    #[test]
    fn spread() {
        let all: Vec<f64> = (0..1000).map(unit).collect();
        assert!(all.iter().all(|u| (0.0..1.0).contains(u)));
        let mean = all.iter().sum::<f64>() / all.len() as f64;
        assert!((0.45..0.55).contains(&mean));
    }

    #[test]
    fn steady() {
        assert_eq!(unit(7), unit(7));
        assert_ne!(unit(7), unit(8));
    }

    #[test]
    fn ramped() {
        let first = start_offset(0, 50, Duration::ZERO);
        let last = start_offset(999, 50, Duration::ZERO);
        assert_eq!(first, Duration::ZERO);
        assert_eq!(last, Duration::from_secs_f64(19.98));
    }

    #[test]
    fn delayed() {
        for n in 0..200 {
            let at = start_offset(n, 50, MAX);
            let base = start_offset(n, 50, Duration::ZERO);
            assert!(at >= base && at <= base + MAX);
        }
    }

    #[test]
    fn zero_ramp() {
        assert_eq!(start_offset(5, 0, Duration::ZERO), Duration::from_secs(5));
    }
}
