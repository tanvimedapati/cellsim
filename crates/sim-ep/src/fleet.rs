use crate::agent::{Agent, Settings as AgentSettings, Stats};
use crate::identity::new_identity;
use crate::link::Link;
use crate::recorder::{self, Recorder, Row};
use crate::store::{self, Saved};
use common::client::HttpClient;
use common::pki::EPM_NAME;
use common::tls;
use eki_stub::source::{KeySource, SeedSource, EP_ROLE};
use proto::ep::{Device, RegisterReply, RegisterRequest};
use serde::Serialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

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
}

#[derive(Default)]
pub struct Live {
    pub started: AtomicU64,
    pub connected: AtomicU64,
    pub dead: AtomicU64,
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
    pub rows: Vec<Row>,
}

struct Outcome {
    registered: bool,
    error: Option<String>,
    stats: Stats,
    rec: Recorder,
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

async fn identity(plan: &Plan, n: usize, rec: &mut Recorder) -> Result<(Saved, bool), String> {
    if let Some(saved) = store::load(&plan.dir, n) {
        return Ok((saved, false));
    }
    let token = plan
        .tokens
        .get(n)
        .ok_or_else(|| format!("no token for endpoint {n}"))?;
    let ident = new_identity().map_err(|e| e.to_string())?;
    let cfg = tls::client_config(&plan.ca, None).map_err(|e| format!("{e:?}"))?;
    let http =
        HttpClient::tls(plan.addr, cfg, EPM_NAME, plan.step_wait).map_err(|e| format!("{e:?}"))?;
    let req = RegisterRequest {
        token: token.clone(),
        csr: ident.csr_pem.clone(),
        device: Device {
            os: OS.into(),
            agent_ver: AGENT_VER.into(),
            host: HOST.into(),
        },
    };
    let started = Instant::now();
    let out: Result<RegisterReply, _> = http.call(REGISTER_PATH, &req).await;
    rec.record(recorder::REGISTER, started.elapsed(), out.is_ok());
    let reply = out.map_err(|f| format!("register: {:?}", f.into_reply()))?;
    let saved = Saved {
        ep_id: reply.ep_id,
        tenant: reply.tenant,
        cert_pem: reply.client_cert,
        key_pem: ident.key_pem,
    };
    store::save(&plan.dir, n, &saved).map_err(|e| e.to_string())?;
    Ok((saved, true))
}

async fn one(plan: Arc<Plan>, n: usize, start: Instant, end: Instant, live: Arc<Live>) -> Outcome {
    let mut out = Outcome {
        registered: false,
        error: None,
        stats: Stats::default(),
        rec: Recorder::default(),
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

async fn session(
    plan: &Plan,
    n: usize,
    end: Instant,
    live: &Live,
    out: &mut Outcome,
) -> Result<(), String> {
    let (saved, fresh) = identity(plan, n, &mut out.rec).await?;
    out.registered = fresh;
    let pair = (saved.cert_pem.as_bytes(), saved.key_pem.as_bytes());
    let cfg = tls::client_config(&plan.ca, Some(pair)).map_err(|e| format!("{e:?}"))?;
    let link = Link::open(plan.addr, cfg, EPM_NAME, plan.step_wait)
        .await
        .map_err(|e| e.to_string())?;
    let settings = AgentSettings {
        kek: SeedSource::new(&plan.seed).kek(EP_ROLE, &saved.ep_id),
        ep_id: saved.ep_id,
        threshold: plan.threshold,
        step_wait: plan.step_wait,
        auth_every: plan.auth_every,
    };
    let mut agent = Agent::new(settings, link);
    live.connected.fetch_add(1, Ordering::Relaxed);
    let ran = agent.run_until(end).await;
    live.connected.fetch_sub(1, Ordering::Relaxed);
    out.stats = agent.stats.clone();
    out.rec.merge(std::mem::take(&mut agent.rec));
    ran.map_err(|e| e.to_string())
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
        rec.merge(o.rec);
    }
    let total = res.auth_ok + res.auth_failed;
    res.error_rate = if total == 0 {
        0.0
    } else {
        res.auth_failed as f64 / total as f64
    };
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
