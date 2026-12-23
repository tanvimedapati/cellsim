use crate::backoff;
use crate::fleet::unit;
use crate::identity::new_identity_for;
use crate::keyring::KeyRing;
use crate::link::{now_ms, Link, LinkError};
use crate::peers::Far;
use crate::policy::LocalPolicy;
use crate::recorder::{self, Recorder};
use crate::slot;
use crate::store;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::config::Retry;
use common::metrics::{result_of, Dir, Meter};
use common::squeeze;
use eki_stub::source::KEY_LEN;
use eki_stub::wrap::KeyWrapper;
use hmac::{Hmac, Mac};
use proto::ep::{EpPush, EpReply, EpRequest, KeysetReason};
use proto::error::ErrorCode;
use sha2::Sha256;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const AGENT_VER: &str = "sim-0.1";
const MODULE: &str = "sim-ep";
const RENEW_RETRY: Duration = Duration::from_secs(30);
const POLICY_RETRY: Duration = Duration::from_secs(15);
const POLICY_JITTER_MS: u64 = 10_000;
const POLICY_TRIES: u32 = 8;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("link: {0}")]
    Link(#[from] LinkError),
    #[error("refused: {0:?}")]
    Refused(ErrorCode),
    #[error("busy, retry after {0:?}")]
    Busy(Option<u64>),
    #[error("unexpected reply: {0}")]
    Unexpected(String),
    #[error("no key to answer with")]
    NoKey,
    #[error("key set did not open")]
    BadSet,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub ok: u64,
    pub failed: u64,
    pub keysets: u64,
    pub recovered: u64,
    pub retried: u64,
    pub gave_up: u64,
    pub pings: u64,
    pub out_of_keys: u64,
    pub policy_acks: u64,
    pub policy_rejected: u64,
    pub last_ack_ms: Option<u64>,
    pub last_acked_ver: u64,
    pub suspended_at_ms: Option<u64>,
    pub took: Vec<Duration>,
    pub last_keys_left: Option<u32>,
    pub last_error: Option<String>,
    pub peer_lookups: u64,
    pub peer_allowed_ok: u64,
    pub peer_denied_ok: u64,
    pub peer_wrong: u64,
    pub peer_skipped: u64,
    pub peer_cross: u64,
    pub peer_cross_allowed_ok: u64,
    pub peer_cross_denied_ok: u64,
    pub renewed: u64,
    pub renew_failed: u64,
    pub renewed_at_s: Option<u64>,
}

impl Stats {
    pub fn percentile(&self, pct: f64) -> Option<Duration> {
        recorder::percentile(&self.took, pct)
    }
}

#[derive(Debug, Clone)]
pub struct PeerPlan {
    pub first: Duration,
    pub every: Duration,
    pub dir: PathBuf,
    pub far: Far,
    pub expect_allow: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RenewPlan {
    pub at_s: u64,
    pub not_after_s: u64,
    pub period_s: u64,
}

#[derive(Debug, Clone)]
pub struct Renewed {
    pub cert_pem: String,
    pub key_pem: String,
    pub not_after_s: u64,
}

pub struct Settings {
    pub peer: Option<PeerPlan>,
    pub renew: Option<RenewPlan>,
    pub ep_id: String,
    pub kek: [u8; KEY_LEN],
    pub threshold: u32,
    pub step_wait: Duration,
    pub auth_every: Option<Duration>,
    pub policy_pub: String,
    pub retry: Retry,
    pub slots: bool,
}

pub struct Agent {
    cfg: Settings,
    link: Link,
    ring: KeyRing,
    held: Option<(String, Vec<Vec<u8>>)>,
    last_answer: Option<EpRequest>,
    auth_every: Duration,
    ping_every: Duration,
    policy: LocalPolicy,
    server_ver: u64,
    tried_ver: u64,
    policy_want: u64,
    policy_retry: Option<tokio::time::Instant>,
    policy_tries: u32,
    suspended: bool,
    pub renewed: Option<Renewed>,
    pub on_ack: Option<Arc<AtomicU64>>,
    pub on_suspend: Option<Arc<AtomicU64>>,
    pub stats: Stats,
    pub rec: Recorder,
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn seconds_of(stamp: &str) -> Result<u64, AgentError> {
    let t = OffsetDateTime::parse(stamp, &Rfc3339).map_err(|_| AgentError::BadSet)?;
    u64::try_from(t.unix_timestamp()).map_err(|_| AgentError::BadSet)
}

fn refused(r: EpReply) -> AgentError {
    match r {
        EpReply::Error(e)
            if matches!(
                e.code,
                ErrorCode::Overloaded | ErrorCode::UpstreamUnavailable
            ) =>
        {
            AgentError::Busy(e.retry_after_s)
        }
        EpReply::Error(e) => AgentError::Refused(e.code),
        other => AgentError::Unexpected(format!("{other:?}")),
    }
}
impl Agent {
    pub fn new(cfg: Settings, link: Link) -> Self {
        let cfg_pub = cfg.policy_pub.clone();
        Self {
            ring: KeyRing::new(cfg.threshold),
            auth_every: cfg.auth_every.unwrap_or_default(),
            cfg,
            link,
            held: None,
            last_answer: None,
            ping_every: Duration::ZERO,
            policy: LocalPolicy::new(cfg_pub),
            server_ver: 0,
            tried_ver: 0,
            policy_want: 0,
            policy_retry: None,
            policy_tries: 0,
            suspended: false,
            renewed: None,
            on_ack: None,
            on_suspend: None,
            stats: Stats::default(),
            rec: Recorder::default(),
        }
    }

    async fn ask(&mut self, kind: &'static str, req: EpRequest) -> Result<EpReply, AgentError> {
        let meter = Meter::new(MODULE);
        meter.request(kind, Dir::Fwd, common::metrics::OK);
        let started = Instant::now();
        let out = self.link.ask(req, self.cfg.step_wait).await;
        let took = started.elapsed();
        let ok = matches!(&out, Ok(r) if !matches!(r, EpReply::Error(_)));
        self.rec.record(kind, took, ok);
        meter.request(kind, Dir::FwdReply, result_of(ok));
        meter.timed(kind, took);
        Ok(out?)
    }

    pub fn keys_left(&self) -> u32 {
        self.ring.left()
    }

    pub async fn hello(&mut self) -> Result<(), AgentError> {
        let req = EpRequest::Hello {
            agent_ver: AGENT_VER.into(),
            policy_ver: self.policy.ver(),
            set_id: self.held.as_ref().map(|h| h.0.clone()),
            keys_left: self.ring.left(),
        };
        match self.ask(recorder::HELLO, req).await? {
            EpReply::HelloOk {
                policy_ver,
                auth_interval_s,
                keepalive_s,
                ..
            } => {
                self.server_ver = policy_ver;
                self.ping_every = self.keepalive(keepalive_s);
                if self.cfg.auth_every.is_none() {
                    self.auth_every = Duration::from_secs(auth_interval_s);
                }
                Ok(())
            }
            other => Err(refused(other)),
        }
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    pub fn policy_ver(&self) -> u64 {
        self.policy.ver()
    }

    async fn acknowledge(&mut self, ver: u64) -> Result<(), AgentError> {
        match self
            .ask(recorder::POLICY_ACK, EpRequest::PolicyAck { ver })
            .await?
        {
            EpReply::StatusOk => {
                self.stats.policy_acks += 1;
                self.stats.last_ack_ms = Some(now_ms());
                self.stats.last_acked_ver = ver;
                if let Some(c) = &self.on_ack {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            other => Err(refused(other)),
        }
    }

    async fn sync_policy(&mut self, ver: u64) -> Result<(), AgentError> {
        if ver <= self.policy.ver() {
            return self.acknowledge(self.policy.ver()).await;
        }
        let req = EpRequest::PolicyGet {
            have_ver: self.policy.ver(),
            gz: true,
        };
        match self.ask(recorder::POLICY_GET, req).await? {
            EpReply::PolicyBundle {
                ver,
                body,
                sig,
                enc,
            } => {
                let plain = match enc.as_deref() {
                    None => Some(body),
                    Some(squeeze::GZIP) => squeeze::unpack(&body),
                    Some(_) => None,
                };
                match plain.map(|p| self.policy.apply(ver, &p, &sig)) {
                    Some(Ok(())) => {
                        self.adopt();
                        self.acknowledge(ver).await
                    }
                    _ => {
                        self.stats.policy_rejected += 1;
                        Ok(())
                    }
                }
            }
            EpReply::NotModified => Ok(()),
            other => Err(refused(other)),
        }
    }

    fn adopt(&mut self) {
        let Some(b) = self.policy.bundle() else {
            return;
        };
        if self.cfg.auth_every.is_none() {
            self.auth_every = Duration::from_secs(b.auth.interval_s);
        }
        self.ping_every = self.keepalive(b.keepalive_s);
    }

    fn keepalive(&self, secs: u64) -> Duration {
        if self.link.is_pull() {
            Duration::ZERO
        } else {
            Duration::from_secs(secs)
        }
    }

    fn mark_suspended(&mut self) {
        self.stats.suspended_at_ms = Some(now_ms());
        self.suspended = true;
        if let Some(c) = &self.on_suspend {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn after_pull(&mut self, out: &Result<u32, AgentError>) {
        match out {
            Ok(_) => {
                let _ = self.sync_policy(self.policy.ver() + 1).await;
            }
            Err(AgentError::Refused(ErrorCode::Suspended)) => self.mark_suspended(),
            Err(AgentError::Refused(
                ErrorCode::BadMac | ErrorCode::KeyUsed | ErrorCode::KeysetExpired,
            )) => self.ring.clear(),
            Err(_) => {}
        }
        self.link.end_cycle();
    }

    fn name_hash(&self) -> u64 {
        slot::hash_of(&self.cfg.ep_id)
    }

    fn retry_delay(&self) -> Duration {
        POLICY_RETRY + Duration::from_millis(self.name_hash() % POLICY_JITTER_MS)
    }

    fn after_auth(&self, planned: tokio::time::Instant, first: bool) -> tokio::time::Instant {
        let interval = u64::try_from(self.auth_every.as_millis()).unwrap_or(u64::MAX);
        if !(self.cfg.slots && first) || interval == 0 {
            return planned + self.auth_every;
        }
        let now = now_ms();
        let phase = slot::phase_ms(self.name_hash(), interval);
        let at = slot::next_ms(phase, interval, now + slot::guard_ms(interval));
        tokio::time::Instant::now() + Duration::from_millis(at - now)
    }

    fn jitter(&self) -> f64 {
        unit(self.name_hash().wrapping_add(self.stats.retried))
    }
    async fn fetch_policy(&mut self, ver: u64) {
        self.policy_want = self.policy_want.max(ver);
        let want = self.policy_want;
        if self.stats.last_acked_ver >= want {
            self.policy_retry = None;
            return;
        }
        match self.sync_policy(want).await {
            Ok(()) => {
                self.tried_ver = want;
                self.policy_retry = None;
                self.policy_tries = 0;
            }
            Err(_) => {
                self.policy_tries += 1;
                self.policy_retry = (self.policy_tries < POLICY_TRIES)
                    .then(|| tokio::time::Instant::now() + self.retry_delay());
            }
        }
    }

    async fn catch_up(&mut self) {
        let want = self.server_ver;
        if want > self.policy.ver() && want > self.tried_ver && self.policy_retry.is_none() {
            self.fetch_policy(want).await;
        }
    }

    async fn on_push(&mut self, push: EpPush) -> Result<(), AgentError> {
        match push {
            EpPush::PolicyUpdate { ver } => {
                self.fetch_policy(ver).await;
                Ok(())
            }
            EpPush::Suspend { .. } => {
                self.mark_suspended();
                let _ = self.ask(recorder::SUSPEND_ACK, EpRequest::SuspendAck).await;
                Ok(())
            }
            EpPush::Reauth { .. } => {
                let _ = self.keyset(KeysetReason::Expired).await;
                Ok(())
            }
        }
    }

    async fn peer_round(&mut self) {
        let Some(plan) = self.cfg.peer.clone() else {
            return;
        };
        let found = match plan.far {
            Far::Local(t) => store::load(&plan.dir, t).and_then(|s| {
                let addr = common::addr::for_ep(&s.ep_id)?;
                Some((addr, s.ep_id))
            }),
            Far::Remote(k) => {
                common::addr::for_remote(k as u32).map(|a| (a, common::addr::remote_id(k as u32)))
            }
        };
        let Some((addr, far_id)) = found else {
            self.stats.peer_skipped += 1;
            return;
        };
        let meter = Meter::new(MODULE);
        meter.request(recorder::PEER, Dir::Fwd, common::metrics::OK);
        let started = Instant::now();
        let out = self
            .link
            .ask(EpRequest::PeerLookup { addr }, self.cfg.step_wait)
            .await;
        let took = started.elapsed();
        let right = match (&out, plan.expect_allow) {
            (Ok(EpReply::PeerOk { ep_id, allow, .. }), true) => *allow && *ep_id == far_id,
            (Ok(EpReply::Error(e)), false) => e.code == ErrorCode::PeerDenied,
            _ => false,
        };
        self.rec.record(recorder::PEER, took, right);
        meter.request(recorder::PEER, Dir::FwdReply, result_of(right));
        meter.timed(recorder::PEER, took);
        self.stats.peer_lookups += 1;
        match (right, plan.expect_allow) {
            (true, true) => self.stats.peer_allowed_ok += 1,
            (true, false) => self.stats.peer_denied_ok += 1,
            (false, _) => self.stats.peer_wrong += 1,
        }
        if matches!(plan.far, Far::Remote(_)) {
            self.stats.peer_cross += 1;
            match (right, plan.expect_allow) {
                (true, true) => self.stats.peer_cross_allowed_ok += 1,
                (true, false) => self.stats.peer_cross_denied_ok += 1,
                (false, _) => {}
            }
        }
    }

    async fn renew_cert(&mut self) -> bool {
        let Ok(ident) = new_identity_for(&self.cfg.ep_id) else {
            self.stats.renew_failed += 1;
            return false;
        };
        let req = EpRequest::CertRenew {
            csr: ident.csr_pem.clone(),
        };
        let out = self.ask(recorder::CERT, req).await;
        match out {
            Ok(EpReply::CertOk { cert, not_after }) => {
                self.renewed = Some(Renewed {
                    cert_pem: cert,
                    key_pem: ident.key_pem,
                    not_after_s: not_after,
                });
                self.stats.renewed += 1;
                self.stats.renewed_at_s = Some(now_s());
                if let Some(r) = &self.renewed {
                    self.link.use_identity(&r.cert_pem, &r.key_pem);
                }
                true
            }
            _ => {
                self.stats.renew_failed += 1;
                false
            }
        }
    }

    pub async fn ping(&mut self) -> Result<(), AgentError> {
        let req = EpRequest::Ping {
            tunnels: 0,
            policy_ver: self.policy.ver(),
        };
        match self.ask(recorder::PING, req).await? {
            EpReply::Pong { policy_ver } => {
                self.stats.pings += 1;
                self.server_ver = policy_ver;
                Ok(())
            }
            other => Err(refused(other)),
        }
    }

    pub async fn keyset(&mut self, reason: KeysetReason) -> Result<(), AgentError> {
        let mut reply = self
            .ask(recorder::KEYSET, EpRequest::KeysetGet { reason })
            .await?;
        let held_elsewhere =
            matches!(&reply, EpReply::Error(e) if e.code == ErrorCode::TooManyKeysets);
        if reason == KeysetReason::First && held_elsewhere {
            reply = self
                .ask(
                    recorder::KEYSET,
                    EpRequest::KeysetGet {
                        reason: KeysetReason::Lost,
                    },
                )
                .await?;
            self.stats.recovered += 1;
        }
        let EpReply::KeysetOk {
            set_id,
            expires_at,
            keys_wrapped_ep,
            ..
        } = reply
        else {
            return Err(refused(reply));
        };
        let wrapped = hex::decode(keys_wrapped_ep).map_err(|_| AgentError::BadSet)?;
        let keys = KeyWrapper::new(self.cfg.kek)
            .unwrap(&wrapped)
            .ok_or(AgentError::BadSet)?;
        let keys: Vec<Vec<u8>> = keys.iter().map(|k| k.to_vec()).collect();
        self.ring
            .install(&set_id, keys.clone(), seconds_of(&expires_at)?);
        self.held = Some((set_id, keys));
        self.stats.keysets += 1;
        Ok(())
    }

    async fn challenge(&mut self) -> Result<String, AgentError> {
        match self.ask(recorder::AUTH_START, EpRequest::AuthStart).await? {
            EpReply::AuthChallenge { nonce, .. } => Ok(nonce),
            other => Err(refused(other)),
        }
    }

    pub async fn auth_once(&mut self) -> Result<u32, AgentError> {
        let started = Instant::now();
        let mut tries = 0;
        let out = loop {
            let out = self.try_auth().await;
            let hint = match &out {
                Err(AgentError::Busy(h)) => Some(*h),
                Err(AgentError::Link(_)) => Some(None),
                _ => None,
            };
            let Some(hint) = hint else { break out };
            if tries >= self.cfg.retry.tries {
                self.stats.gave_up += 1;
                break out;
            }
            let pause = backoff::wait(&self.cfg.retry, tries, hint, self.jitter());
            tries += 1;
            self.stats.retried += 1;
            tokio::time::sleep(pause).await;
        };
        self.rec
            .record(recorder::AUTH, started.elapsed(), out.is_ok());
        match &out {
            Ok(left) => {
                self.stats.ok += 1;
                self.stats.took.push(started.elapsed());
                self.stats.last_keys_left = Some(*left);
            }
            Err(e) => {
                if matches!(e, AgentError::NoKey) {
                    self.stats.out_of_keys += 1;
                }
                self.stats.failed += 1;
                self.stats.last_error = Some(e.to_string());
            }
        }
        out
    }

    async fn try_auth(&mut self) -> Result<u32, AgentError> {
        if let Some(reason) = self.ring.reason(now_s()) {
            self.keyset(reason).await?;
        }
        let nonce = self.challenge().await?;
        let raw = STANDARD
            .decode(&nonce)
            .map_err(|_| AgentError::Unexpected("nonce".into()))?;
        let a = self
            .ring
            .answer(now_s(), &raw, &self.cfg.ep_id)
            .ok_or(AgentError::NoKey)?;
        let req = EpRequest::AuthAnswer {
            nonce,
            set_id: a.set_id,
            idx: a.idx,
            mac: a.mac,
        };
        self.last_answer = Some(req.clone());
        match self.ask(recorder::AUTH_ANSWER, req).await? {
            EpReply::AuthResult {
                ok: true,
                keys_left,
                ..
            } => Ok(keys_left),
            other => Err(refused(other)),
        }
    }

    pub async fn answer_twice(
        &mut self,
        other: &mut Link,
    ) -> Result<(EpReply, EpReply), AgentError> {
        if let Some(reason) = self.ring.reason(now_s()) {
            self.keyset(reason).await?;
        }
        let nonce = self.challenge().await?;
        let raw = STANDARD
            .decode(&nonce)
            .map_err(|_| AgentError::Unexpected("nonce".into()))?;
        let a = self
            .ring
            .answer(now_s(), &raw, &self.cfg.ep_id)
            .ok_or(AgentError::NoKey)?;
        let req = EpRequest::AuthAnswer {
            nonce,
            set_id: a.set_id,
            idx: a.idx,
            mac: a.mac,
        };
        let wait = self.cfg.step_wait;
        let (x, y) = tokio::join!(self.link.ask(req.clone(), wait), other.ask(req, wait));
        Ok((x?, y?))
    }

    pub async fn resend_last(&mut self) -> Result<EpReply, AgentError> {
        let req = self.last_answer.clone().ok_or(AgentError::NoKey)?;
        Ok(self.link.ask(req, self.cfg.step_wait).await?)
    }

    pub async fn reuse_first(&mut self) -> Result<EpReply, AgentError> {
        let (set_id, keys) = self.held.clone().ok_or(AgentError::NoKey)?;
        let nonce = self.challenge().await?;
        let raw = STANDARD
            .decode(&nonce)
            .map_err(|_| AgentError::Unexpected("nonce".into()))?;
        let mut m = Hmac::<Sha256>::new_from_slice(&keys[0]).map_err(|_| AgentError::BadSet)?;
        m.update(&raw);
        m.update(self.cfg.ep_id.as_bytes());
        let req = EpRequest::AuthAnswer {
            nonce,
            set_id,
            idx: 0,
            mac: hex::encode(m.finalize().into_bytes()),
        };
        Ok(self.link.ask(req, self.cfg.step_wait).await?)
    }

    pub async fn run(&mut self, rounds: u32) -> Result<(), AgentError> {
        self.run_with(rounds, |_| {}).await
    }

    pub async fn run_with(
        &mut self,
        rounds: u32,
        tick: impl FnMut(&Stats),
    ) -> Result<(), AgentError> {
        self.drive(rounds, None, tick).await
    }

    pub async fn run_until(&mut self, until: tokio::time::Instant) -> Result<(), AgentError> {
        self.drive(u32::MAX, Some(until), |_| {}).await
    }

    async fn drive(
        &mut self,
        rounds: u32,
        until: Option<tokio::time::Instant>,
        mut tick: impl FnMut(&Stats),
    ) -> Result<(), AgentError> {
        self.hello().await?;
        self.catch_up().await;
        let start = tokio::time::Instant::now();
        let mut next_auth = start;
        let mut next_ping = start + self.ping_every;
        let mut next_peer = self.cfg.peer.as_ref().map(|p| start + p.first);
        let mut next_renew = self
            .cfg
            .renew
            .map(|r| start + Duration::from_secs(r.at_s.saturating_sub(now_s())));
        let mut left = rounds;
        let mut spread = false;
        while left > 0 && !self.suspended {
            while let Some(p) = self.link.take_push() {
                self.on_push(p).await?;
            }
            if self.suspended {
                break;
            }
            let mut wake = if self.ping_every.is_zero() {
                next_auth
            } else {
                next_auth.min(next_ping)
            };
            for due in [next_peer, next_renew, self.policy_retry]
                .into_iter()
                .flatten()
            {
                wake = wake.min(due);
            }
            if until.is_some_and(|u| wake >= u) {
                break;
            }
            let pushed = tokio::select! {
                _ = tokio::time::sleep_until(wake) => None,
                p = self.link.next_push() => Some(p?),
            };
            if let Some(p) = pushed {
                self.on_push(p).await?;
                continue;
            }
            let now = tokio::time::Instant::now();
            if now >= next_auth {
                let out = self.auth_once().await;
                if self.link.is_pull() {
                    self.after_pull(&out).await;
                }
                tick(&self.stats);
                next_auth = self.after_auth(next_auth, !spread);
                spread = true;
                left -= 1;
            }
            if let Some(due) = next_peer.filter(|d| now >= *d) {
                self.peer_round().await;
                let every = self.cfg.peer.as_ref().map(|p| p.every);
                next_peer = every.map(|e| due + e);
            }
            if self.policy_retry.is_some_and(|d| now >= d) {
                self.policy_retry = None;
                self.fetch_policy(0).await;
            }
            if next_renew.is_some_and(|d| now >= d) {
                let period = self.cfg.renew.map(|r| Duration::from_secs(r.period_s));
                next_renew = if self.renew_cert().await {
                    period.map(|p| now + p)
                } else {
                    Some(now + RENEW_RETRY)
                };
            }
            if !self.ping_every.is_zero() && now >= next_ping {
                let _ = self.ping().await;
                self.catch_up().await;
                next_ping += self.ping_every;
            }
            self.link.end_cycle();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::error::ErrorReply;

    fn stats(ms: &[u64]) -> Stats {
        Stats {
            took: ms.iter().map(|m| Duration::from_millis(*m)).collect(),
            ..Stats::default()
        }
    }

    #[test]
    fn none() {
        assert_eq!(stats(&[]).percentile(99.0), None);
    }

    #[test]
    fn one() {
        assert_eq!(stats(&[7]).percentile(99.0), Some(Duration::from_millis(7)));
    }

    #[test]
    fn spread() {
        let s = stats(&[50, 10, 40, 20, 30]);
        assert_eq!(s.percentile(0.0), Some(Duration::from_millis(10)));
        assert_eq!(s.percentile(50.0), Some(Duration::from_millis(30)));
        assert_eq!(s.percentile(100.0), Some(Duration::from_millis(50)));
    }

    #[test]
    fn busy_maps() {
        let r = EpReply::Error(ErrorReply::new(ErrorCode::Overloaded, "x").retry_after(5));
        assert!(matches!(refused(r), AgentError::Busy(Some(5))));
    }

    #[test]
    fn others_stay() {
        let r = EpReply::Error(ErrorReply::new(ErrorCode::BadMac, "x"));
        assert!(matches!(refused(r), AgentError::Refused(ErrorCode::BadMac)));
    }
}
