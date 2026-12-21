use crate::auth::{AuthError, Authenticator};
use crate::bundles::Bundles;
use crate::endpoints::{EndpointStore, EpRecord};
use crate::failures::FailureCounter;
use crate::keysets::KeysetService;
use crate::ledger::KeyLedger;
use crate::nonce::NonceStore;
use crate::policy::Policy;
use crate::push::Acks;
use crate::regional::RegionalClient;
use crate::session::Handler;
use crate::verify::KeyVerifier;
use common::ids::EpId;
use common::metrics::Meter;
use common::squeeze;
use cpol::engine::Ctx;
use proto::admin::EndpointStatus;
use proto::ep::{EpReply, EpRequest, KeysetReason};
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::{Action, DecideReq, Decision, PolicyBundle};
use proto::regional::{CertReq, PeerReq};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const SESSION_BYTES: usize = 8;
const CERT_RENEW: &str = "cert.renew";
const CERT_DENIED: &str = "cert.denied";
const PEER_OK: &str = "peer.ok";
const PEER_DENIED: &str = "peer.denied";

pub struct CellHandler<E, F, N, V, L, B, R> {
    endpoints: E,
    failures: F,
    auth: Authenticator<N, V, L>,
    keysets: KeysetService<R, V, L>,
    bundles: B,
    clock: fn() -> u64,
    challenge_retry_s: u64,
    acks: Arc<Acks>,
    policy: Policy,
    packed: Mutex<HashMap<String, (u64, Arc<String>)>>,
}

#[derive(Clone, Copy)]
struct About<'a> {
    peer: Option<(&'a str, &'a str)>,
    csr_ok: bool,
}

impl Default for About<'_> {
    fn default() -> Self {
        Self {
            peer: None,
            csr_ok: true,
        }
    }
}

fn refuse(code: ErrorCode, msg: &str) -> EpReply {
    EpReply::Error(ErrorReply::new(code, msg))
}

impl<E, F, N, V, L, B, R> CellHandler<E, F, N, V, L, B, R>
where
    E: EndpointStore + Send + Sync,
    F: FailureCounter + Send + Sync,
    N: NonceStore + Send + Sync,
    V: KeyVerifier + Send + Sync,
    L: KeyLedger + Send + Sync,
    B: Bundles + Send + Sync,
    R: RegionalClient + Send + Sync,
{
    pub fn new(
        endpoints: E,
        failures: F,
        auth: Authenticator<N, V, L>,
        keysets: KeysetService<R, V, L>,
        bundles: B,
        clock: fn() -> u64,
        challenge_retry_s: u64,
    ) -> Self {
        Self {
            endpoints,
            failures,
            auth,
            keysets,
            bundles,
            clock,
            challenge_retry_s,
            acks: Arc::new(Acks::default()),
            policy: Policy::Local,
            packed: Mutex::default(),
        }
    }

    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    pub fn acks(&self) -> Arc<Acks> {
        self.acks.clone()
    }

    async fn gate(
        &self,
        ep: &str,
        rec: &EpRecord,
        bundle: &PolicyBundle,
        action: Action,
        standing: (u32, bool),
    ) -> Option<EpReply> {
        self.decision(ep, rec, bundle, action, standing, About::default())
            .await
            .err()
    }

    async fn decision(
        &self,
        ep: &str,
        rec: &EpRecord,
        bundle: &PolicyBundle,
        action: Action,
        (sets_in_ttl, old_set_used_up): (u32, bool),
        about: About<'_>,
    ) -> Result<Decision, EpReply> {
        let peer = about.peer;
        let csr_ok = about.csr_ok;
        let failures = match self.failures.count(ep).await {
            Ok(n) => n,
            Err(e) => return Err(refuse(ErrorCode::UpstreamUnavailable, &e.0)),
        };
        let peer_bundle = peer
            .map(|(_, t)| t)
            .filter(|t| *t != rec.tenant)
            .and_then(|t| self.bundles.get(t));
        let ctx = Ctx {
            now_s: (self.clock)(),
            enrolled: true,
            status: rec.status,
            failures,
            sets_in_ttl,
            old_set_used_up,
            csr_matches: csr_ok,
            offline_s: 0,
            peer_bundle: peer_bundle.as_deref(),
        };
        let req = DecideReq {
            tenant: rec.tenant.clone(),
            ep_id: ep.to_string(),
            action,
            peer_ep: peer.map(|(e, _)| e.to_string()),
            peer_tenant: peer.map(|(_, t)| t.to_string()),
        };
        let d = self.policy.decide(bundle, &req, &ctx).await;
        if d.allow {
            return Ok(d);
        }
        let code = d.reason.unwrap_or(ErrorCode::UpstreamUnavailable);
        let mut reply = ErrorReply::new(code, "refused by policy");
        if code == ErrorCode::LockedOut {
            if let Ok(left) = self.failures.remaining_s(ep).await {
                reply = reply.retry_after(left);
            }
        }
        Err(EpReply::Error(reply))
    }

    async fn far(&self, addr: &str) -> Result<(String, String), EpReply> {
        if let Some(peer_id) = common::addr::ep_of(addr) {
            return match self.endpoints.get(&peer_id).await {
                Ok(Some(p)) if p.status == EndpointStatus::Active => Ok((peer_id, p.tenant)),
                Ok(_) => Err(refuse(ErrorCode::PeerDenied, "peer not reachable")),
                Err(e) => Err(refuse(ErrorCode::UpstreamUnavailable, &e.0)),
            };
        }
        if common::addr::remote_index(addr).is_none() {
            return Err(refuse(ErrorCode::PeerDenied, "unknown address"));
        }
        let req = PeerReq {
            addr: addr.to_string(),
        };
        match self.keysets.far_peer(&req).await {
            Ok(info) => Ok((info.ep_id, info.tenant)),
            Err(e) => Err(EpReply::Error(e)),
        }
    }

    async fn peer_inner(
        &self,
        id: &str,
        rec: &EpRecord,
        bundle: &PolicyBundle,
        addr: &str,
    ) -> EpReply {
        let (peer_id, far_tenant) = match self.far(addr).await {
            Ok(found) => found,
            Err(denied) => return denied,
        };
        let asked = Some((peer_id.as_str(), far_tenant.as_str()));
        match self
            .decision(
                id,
                rec,
                bundle,
                Action::Peer,
                (0, false),
                About {
                    peer: asked,
                    csr_ok: true,
                },
            )
            .await
        {
            Err(denied) => denied,
            Ok(d) => EpReply::PeerOk {
                ike_id: peer_id.clone(),
                ep_id: peer_id,
                tenant: far_tenant,
                addr: addr.to_string(),
                allow: true,
                idle_s: d.obligations.idle_s,
            },
        }
    }
    async fn peer(&self, id: &str, rec: &EpRecord, bundle: &PolicyBundle, addr: &str) -> EpReply {
        let out = self.peer_inner(id, rec, bundle, addr).await;

        let event = if matches!(out, EpReply::PeerOk { .. }) {
            PEER_OK
        } else {
            PEER_DENIED
        };

        let _ = self.endpoints.audit(id, event, addr).await;

        out
    }
    async fn cert(&self, id: &str, rec: &EpRecord, bundle: &PolicyBundle, csr: &str) -> EpReply {
        let ok = crate::csr::names(csr, id);
        if let Err(denied) = self
            .decision(
                id,
                rec,
                bundle,
                Action::Cert,
                (0, false),
                About {
                    peer: None,
                    csr_ok: ok,
                },
            )
            .await
        {
            let _ = self.endpoints.audit(id, CERT_DENIED, "").await;
            return denied;
        }
        let req = CertReq {
            ep_id: id.to_string(),
            csr: csr.to_string(),
        };
        match self.keysets.renew(&req).await {
            Err(e) => EpReply::Error(e),
            Ok(r) => {
                if let Err(e) = self.endpoints.set_serial(id, &r.serial).await {
                    return refuse(ErrorCode::UpstreamUnavailable, &e.0);
                }
                let _ = self.endpoints.audit(id, CERT_RENEW, &r.serial).await;
                EpReply::CertOk {
                    cert: r.cert,
                    not_after: r.not_after,
                }
            }
        }
    }

    async fn keyset(
        &self,
        ep: &str,
        rec: &EpRecord,
        bundle: &PolicyBundle,
        reason: KeysetReason,
    ) -> EpReply {
        let standing = match self.keysets.standing(ep, bundle, (self.clock)()).await {
            Ok(s) => s,
            Err(e) => return EpReply::Error(e),
        };
        if reason == KeysetReason::Lost {
            let open = (standing.0, true);
            if let Some(denied) = self.gate(ep, rec, bundle, Action::Keyset, open).await {
                return denied;
            }
            if let Err(e) = self.keysets.recover(ep, standing.0).await {
                return EpReply::Error(e);
            }
        } else if let Some(denied) = self.gate(ep, rec, bundle, Action::Keyset, standing).await {
            return denied;
        }
        match self.keysets.issue(ep, &rec.tenant, bundle).await {
            Ok(i) => EpReply::KeysetOk {
                set_id: i.set_id,
                idx: 0,
                ttl_s: i.ttl_s,
                generated_at: i.generated_at,
                expires_at: i.expires_at,
                keys_wrapped_ep: i.keys_wrapped_ep,
            },
            Err(e) => EpReply::Error(e),
        }
    }

    fn packed_body(&self, tenant: &str, ver: u64, body: &str) -> Arc<String> {
        let mut cache = self.packed.lock().unwrap();
        if let Some((v, text)) = cache.get(tenant) {
            if *v == ver {
                return text.clone();
            }
        }
        let text = Arc::new(squeeze::pack(body));
        cache.insert(tenant.to_string(), (ver, text.clone()));
        text
    }

    fn policy_get(&self, rec: &EpRecord, have_ver: u64, gz: bool) -> EpReply {
        if rec.status == EndpointStatus::Suspended {
            return refuse(ErrorCode::Suspended, "endpoint is suspended");
        }
        let Some(signed) = self.bundles.signed(&rec.tenant) else {
            return EpReply::NotModified;
        };
        if signed.ver <= have_ver {
            return EpReply::NotModified;
        }
        if gz && signed.body.len() >= squeeze::MIN_BYTES {
            let body = self.packed_body(&rec.tenant, signed.ver, &signed.body);
            return EpReply::PolicyBundle {
                ver: signed.ver,
                body: body.as_ref().clone(),
                sig: signed.sig.clone(),
                enc: Some(squeeze::GZIP.to_string()),
            };
        }
        EpReply::PolicyBundle {
            ver: signed.ver,
            body: signed.body.clone(),
            sig: signed.sig.clone(),
            enc: None,
        }
    }

    async fn policy_ack(&self, ep: &str, rec: &EpRecord, ver: u64) -> EpReply {
        if rec.status == EndpointStatus::Suspended {
            return refuse(ErrorCode::Suspended, "endpoint is suspended");
        }
        if let Err(e) = self.endpoints.set_policy_acked(ep, ver).await {
            return refuse(ErrorCode::UpstreamUnavailable, &e.0);
        }
        self.acks
            .record(&Meter::new(crate::session::MODULE), &rec.tenant, ver);
        EpReply::StatusOk
    }

    async fn hello(&self, ep: &str, bundle: &PolicyBundle) -> EpReply {
        if let Err(e) = self.endpoints.touch(ep).await {
            return refuse(ErrorCode::UpstreamUnavailable, &e.0);
        }
        let mut raw = [0u8; SESSION_BYTES];
        if let Err(e) = getrandom::getrandom(&mut raw) {
            return refuse(ErrorCode::UpstreamUnavailable, &e.to_string());
        }
        EpReply::HelloOk {
            session: format!("sess-{}", hex::encode(raw)),
            server_time: crate::session::now_ms(),
            policy_ver: bundle.ver,
            auth_interval_s: bundle.auth.interval_s,
            keepalive_s: bundle.keepalive_s,
        }
    }

    async fn start(&self, ep: &str) -> EpReply {
        match self.auth.challenge(ep).await {
            Ok(c) => EpReply::AuthChallenge {
                nonce: c.nonce,
                expires_in_s: c.expires_in_s,
            },
            Err(e) => self.failed(ep, e, 0).await,
        }
    }

    async fn answer(
        &self,
        ep: &str,
        bundle: &PolicyBundle,
        (nonce, set_id, idx, mac): (&str, &str, u32, &str),
    ) -> EpReply {
        match self.auth.answer(ep, nonce, set_id, idx, mac).await {
            Ok(g) => match self.failures.clear(ep).await {
                Ok(()) => EpReply::AuthResult {
                    ok: true,
                    keys_left: g.keys_left,
                    next_auth_s: bundle.auth.interval_s,
                },
                Err(e) => refuse(ErrorCode::UpstreamUnavailable, &e.0),
            },
            Err(e) => self.failed(ep, e, bundle.auth.lockout_s).await,
        }
    }

    async fn failed(&self, ep: &str, why: AuthError, lockout_s: u64) -> EpReply {
        if why == AuthError::BadMac {
            if let Err(e) = self.failures.record(ep, lockout_s).await {
                return refuse(ErrorCode::UpstreamUnavailable, &e.0);
            }
        }
        let mut reply = ErrorReply::new(why.code(), "authentication refused");
        if why == AuthError::ChallengeOpen {
            reply = reply.retry_after(self.challenge_retry_s);
        }
        EpReply::Error(reply)
    }
}

impl<E, F, N, V, L, B, R> Handler for CellHandler<E, F, N, V, L, B, R>
where
    E: EndpointStore + Send + Sync,
    F: FailureCounter + Send + Sync,
    N: NonceStore + Send + Sync,
    V: KeyVerifier + Send + Sync,
    L: KeyLedger + Send + Sync,
    B: Bundles + Send + Sync,
    R: RegionalClient + Send + Sync,
{
    async fn tenant_of(&self, ep: &EpId) -> Option<String> {
        self.endpoints
            .get(ep.as_str())
            .await
            .ok()
            .flatten()
            .map(|r| r.tenant)
    }

    async fn handle(&self, ep: &EpId, req: EpRequest) -> EpReply {
        let id = ep.as_str();
        let rec = match self.endpoints.get(id).await {
            Ok(Some(r)) => r,
            Ok(None) => return refuse(ErrorCode::UnknownEndpoint, "not enrolled in this cell"),
            Err(e) => return refuse(ErrorCode::UpstreamUnavailable, &e.0),
        };
        let Some(bundle) = self.bundles.get(&rec.tenant) else {
            return refuse(ErrorCode::UpstreamUnavailable, "no policy for this tenant");
        };
        match req {
            EpRequest::Ping { .. } => EpReply::Pong {
                policy_ver: bundle.ver,
            },
            EpRequest::Hello { .. } => match self
                .gate(id, &rec, &bundle, Action::Hello, (0, false))
                .await
            {
                Some(denied) => denied,
                None => self.hello(id, &bundle).await,
            },
            EpRequest::AuthStart => {
                match self.gate(id, &rec, &bundle, Action::Auth, (0, false)).await {
                    Some(denied) => denied,
                    None => self.start(id).await,
                }
            }
            EpRequest::AuthAnswer {
                nonce,
                set_id,
                idx,
                mac,
            } => match self.gate(id, &rec, &bundle, Action::Auth, (0, false)).await {
                Some(denied) => denied,
                None => self.answer(id, &bundle, (&nonce, &set_id, idx, &mac)).await,
            },
            EpRequest::KeysetGet { reason } => self.keyset(id, &rec, &bundle, reason).await,
            EpRequest::PolicyGet { have_ver, gz } => self.policy_get(&rec, have_ver, gz),
            EpRequest::PolicyAck { ver } => self.policy_ack(id, &rec, ver).await,
            EpRequest::CertRenew { csr } => self.cert(id, &rec, &bundle, &csr).await,
            EpRequest::PeerLookup { addr } => self.peer(id, &rec, &bundle, &addr).await,
            EpRequest::SuspendAck => EpReply::StatusOk,
            _ => refuse(ErrorCode::UpstreamUnavailable, "not built yet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundles::tests::sample;
    use crate::bundles::MemBundles;
    use crate::endpoints::PgEndpoints;
    use crate::failures::RedisFailures;
    use crate::ledger::PgLedger;
    use crate::nonce::RedisNonceStore;
    use crate::verify::SoftVerifier;
    use axum::body::Body;
    use axum::http::Request;
    use axum::Router;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use common::config::Settings;
    use eki_stub::source::{KeySource, SeedSource, CELL_ROLE, EP_ROLE};
    use eki_stub::wrap::KeyWrapper;
    use hmac::{Hmac, Mac};
    use http_body_util::BodyExt;
    use proto::admin::EndpointStatus;
    use proto::ep::RegisterReply;
    use proto::regional::{CertReply, KeysetReply, KeysetReq, PeerInfo, PeerReq, RegisterReq};
    use sha2::Sha256;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use sqlx::PgPool;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TENANT: &str = "T1";
    const VER: u64 = 7;
    const COUNT: u32 = 5;
    const LIFE_S: u64 = 1500;
    const NONCE_TTL: u64 = 30;
    const MAX_FAILURES: u32 = 3;
    const CELL: &str = "cell-1";
    const SEED: &[u8] = b"handler-test-seed";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    type H = CellHandler<
        PgEndpoints,
        RedisFailures,
        RedisNonceStore,
        Arc<SoftVerifier>,
        PgLedger,
        Arc<MemBundles>,
        Eki,
    >;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Real,
        Down,
        Garbage,
        Short,
    }

    struct Eki {
        app: Router,
        mode: Mode,
    }

    impl Eki {
        fn new(mode: Mode) -> Self {
            let source = SeedSource::new(SEED);
            let app = eki_stub::api::router(Arc::new(eki_stub::api::App {
                source,
                clock: now_s,
            }));
            Self { app, mode }
        }
    }

    impl RegionalClient for Eki {
        async fn register(&self, _req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
            Err(ErrorReply::new(ErrorCode::UpstreamUnavailable, "unused"))
        }

        async fn peer(&self, req: &PeerReq) -> Result<PeerInfo, ErrorReply> {
            match common::addr::remote_index(&req.addr) {
                Some(k) if k < REMOTE_COUNT => Ok(PeerInfo {
                    ep_id: common::addr::remote_id(k),
                    tenant: TENANT.into(),
                    cell: "cell-2".into(),
                }),
                _ => Err(ErrorReply::new(ErrorCode::PeerDenied, "unknown")),
            }
        }

        async fn cert(&self, _req: &CertReq) -> Result<CertReply, ErrorReply> {
            Ok(CertReply {
                cert: NEW_CERT.into(),
                not_after: NEW_NOT_AFTER,
                serial: NEW_SERIAL.into(),
            })
        }

        async fn keyset(&self, req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
            if self.mode == Mode::Down {
                return Err(ErrorReply::new(ErrorCode::UpstreamUnavailable, "down"));
            }
            let mut asked = req.clone();
            if self.mode == Mode::Short {
                asked.count -= 1;
            }
            let http = Request::post("/eki/v1/keysets")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&asked).unwrap()))
                .unwrap();
            let res = self.app.clone().oneshot(http).await.unwrap();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let mut reply: KeysetReply = serde_json::from_slice(&bytes).unwrap();
            if self.mode == Mode::Garbage {
                reply.keys_wrapped_cell = "00ff".into();
            }
            Ok(reply)
        }
    }

    struct Rig {
        h: H,
        ep: EpId,
        eps: PgEndpoints,
        failures: RedisFailures,
        bundles: Arc<MemBundles>,
        pool: PgPool,
    }

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn key(i: u32) -> Vec<u8> {
        vec![i as u8 + 1; 32]
    }

    fn mac(i: u32, nonce_b64: &str, ep: &str) -> String {
        let nonce = STANDARD.decode(nonce_b64).unwrap();
        let mut m = Hmac::<Sha256>::new_from_slice(&key(i)).unwrap();
        m.update(&nonce);
        m.update(ep.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    async fn build(preset: bool, mode: Mode) -> Rig {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
        let eps = PgEndpoints::connect(HOST, port, user, db).await.unwrap();
        let ledger = PgLedger::connect(HOST, port, user, db).await.unwrap();
        let nonces = RedisNonceStore::connect(HOST, cfg.db.redis_port)
            .await
            .unwrap();
        let failures = RedisFailures::connect(HOST, cfg.db.redis_port)
            .await
            .unwrap();
        let opts = PgConnectOptions::new()
            .host(HOST)
            .port(port)
            .username(user)
            .database(db);
        let pool = PgPoolOptions::new().connect_with(opts).await.unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let id = format!("h-{}-{n}", std::process::id());
        let set = format!("s-{id}");
        eps.add(&id, TENANT, "0a").await.unwrap();
        let verifier = Arc::new(SoftVerifier::new());
        if preset {
            let t = now_s();
            ledger
                .store_set(&id, &set, COUNT, t, t + LIFE_S)
                .await
                .unwrap();
            verifier.install(&set, (0..COUNT).map(key).collect(), LIFE_S);
        }
        let auth = Authenticator::new(
            nonces,
            verifier.clone(),
            ledger.clone(),
            NONCE_TTL,
            cfg.auth.nonce_bytes,
        );
        let cell_kek = SeedSource::new(SEED).kek(CELL_ROLE, CELL);
        let keysets = KeysetService::new(Eki::new(mode), verifier, ledger, CELL, cell_kek);
        let bundles = Arc::new(MemBundles::new());
        let mut b = sample(TENANT, VER);
        b.auth.max_failures = MAX_FAILURES;
        bundles.put(b);
        let h = CellHandler::new(
            eps.clone(),
            failures.clone(),
            auth,
            keysets,
            bundles.clone(),
            now_s,
            NONCE_TTL,
        );
        Rig {
            h,
            ep: EpId::new(id),
            eps,
            failures,
            bundles,
            pool,
        }
    }

    async fn rig() -> Rig {
        build(true, Mode::Real).await
    }

    async fn clean(r: &Rig) {
        let id = r.ep.as_str();
        r.failures.clear(id).await.unwrap();
        for q in [
            "DELETE FROM audit WHERE ep_id = $1",
            "DELETE FROM kauth WHERE set_id IN (SELECT set_id FROM key_sets WHERE ep_id = $1)",
            "DELETE FROM key_sets WHERE ep_id = $1",
            "DELETE FROM endpoints WHERE ep_id = $1",
        ] {
            sqlx::query(q).bind(id).execute(&r.pool).await.unwrap();
        }
    }

    fn hello() -> EpRequest {
        EpRequest::Hello {
            agent_ver: "t".into(),
            policy_ver: 0,
            set_id: None,
            keys_left: 0,
        }
    }

    fn code(reply: &EpReply) -> ErrorCode {
        match reply {
            EpReply::Error(e) => e.code,
            other => panic!("{other:?}"),
        }
    }

    async fn ask(r: &Rig, req: EpRequest) -> EpReply {
        r.h.handle(&r.ep, req).await
    }

    async fn login(r: &Rig, idx: u32, key_idx: u32) -> EpReply {
        let nonce = match ask(r, EpRequest::AuthStart).await {
            EpReply::AuthChallenge { nonce, .. } => nonce,
            other => return other,
        };
        let req = EpRequest::AuthAnswer {
            mac: mac(key_idx, &nonce, r.ep.as_str()),
            nonce,
            set_id: format!("s-{}", r.ep.as_str()),
            idx,
        };
        ask(r, req).await
    }

    #[tokio::test]
    async fn hi() {
        let r = rig().await;
        match ask(&r, hello()).await {
            EpReply::HelloOk {
                session,
                policy_ver,
                auth_interval_s,
                keepalive_s,
                ..
            } => {
                assert!(session.starts_with("sess-"));
                assert_eq!(policy_ver, VER);
                assert_eq!(auth_interval_s, 600);
                assert_eq!(keepalive_s, 60);
            }
            other => panic!("{other:?}"),
        }
        clean(&r).await;
    }

    #[tokio::test]
    async fn stranger() {
        let r = rig().await;
        clean(&r).await;
        assert_eq!(code(&ask(&r, hello()).await), ErrorCode::UnknownEndpoint);
    }

    #[tokio::test]
    async fn paused() {
        let r = rig().await;
        r.eps
            .set_status(r.ep.as_str(), EndpointStatus::Suspended)
            .await
            .unwrap();
        assert_eq!(code(&ask(&r, hello()).await), ErrorCode::Suspended);
        assert_eq!(
            code(&ask(&r, EpRequest::AuthStart).await),
            ErrorCode::Suspended
        );
        clean(&r).await;
    }

    #[tokio::test]
    async fn good() {
        let r = rig().await;
        let want = EpReply::AuthResult {
            ok: true,
            keys_left: COUNT - 1,
            next_auth_s: 600,
        };
        assert_eq!(login(&r, 0, 0).await, want);
        clean(&r).await;
    }

    #[tokio::test]
    async fn replay() {
        let r = rig().await;
        let nonce = match ask(&r, EpRequest::AuthStart).await {
            EpReply::AuthChallenge { nonce, .. } => nonce,
            other => panic!("{other:?}"),
        };
        let req = EpRequest::AuthAnswer {
            mac: mac(0, &nonce, r.ep.as_str()),
            nonce,
            set_id: format!("s-{}", r.ep.as_str()),
            idx: 0,
        };
        assert!(matches!(
            ask(&r, req.clone()).await,
            EpReply::AuthResult { .. }
        ));
        assert_eq!(code(&ask(&r, req).await), ErrorCode::NonceUnknown);
        clean(&r).await;
    }

    #[tokio::test]
    async fn reuse() {
        let r = rig().await;
        login(&r, 0, 0).await;
        assert_eq!(code(&login(&r, 0, 0).await), ErrorCode::KeyUsed);
        clean(&r).await;
    }

    #[tokio::test]
    async fn wrong() {
        let r = rig().await;
        assert_eq!(code(&login(&r, 0, 3).await), ErrorCode::BadMac);
        assert_eq!(r.failures.count(r.ep.as_str()).await.unwrap(), 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn locked() {
        let r = rig().await;
        for _ in 0..MAX_FAILURES {
            assert_eq!(code(&login(&r, 0, 3).await), ErrorCode::BadMac);
        }
        match ask(&r, EpRequest::AuthStart).await {
            EpReply::Error(e) => {
                assert_eq!(e.code, ErrorCode::LockedOut);
                assert!(e.retry_after_s.unwrap() > 0);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(code(&ask(&r, hello()).await), ErrorCode::LockedOut);
        clean(&r).await;
    }

    #[tokio::test]
    async fn reset() {
        let r = rig().await;
        login(&r, 0, 3).await;
        login(&r, 0, 3).await;
        assert!(matches!(login(&r, 0, 0).await, EpReply::AuthResult { .. }));
        assert_eq!(r.failures.count(r.ep.as_str()).await.unwrap(), 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn used_only() {
        let r = rig().await;
        login(&r, 0, 0).await;
        login(&r, 0, 0).await;
        assert_eq!(r.failures.count(r.ep.as_str()).await.unwrap(), 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn open() {
        let r = rig().await;
        ask(&r, EpRequest::AuthStart).await;
        match ask(&r, EpRequest::AuthStart).await {
            EpReply::Error(e) => {
                assert_eq!(e.code, ErrorCode::Overloaded);
                assert_eq!(e.retry_after_s, Some(NONCE_TTL));
            }
            other => panic!("{other:?}"),
        }
        clean(&r).await;
    }

    #[tokio::test]
    async fn no_policy() {
        let r = rig().await;
        let other = EpId::new(r.ep.as_str());
        r.eps.add(other.as_str(), "T9", "0b").await.unwrap();
        let got = r.h.handle(&other, hello()).await;
        assert_eq!(code(&got), ErrorCode::UpstreamUnavailable);
        assert!(r.bundles.get("T9").is_none());
        clean(&r).await;
    }

    #[tokio::test]
    async fn ping() {
        let r = rig().await;
        let req = EpRequest::Ping {
            tunnels: 0,
            policy_ver: 0,
        };
        assert_eq!(ask(&r, req).await, EpReply::Pong { policy_ver: VER });
        clean(&r).await;
    }

    #[tokio::test]
    async fn later() {
        let r = rig().await;
        let req = EpRequest::Status {
            counters: Default::default(),
        };
        assert_eq!(code(&ask(&r, req).await), ErrorCode::UpstreamUnavailable);
        clean(&r).await;
    }

    #[tokio::test]
    async fn seen() {
        let r = rig().await;
        ask(&r, hello()).await;
        let row =
            sqlx::query("SELECT last_seen IS NOT NULL AS seen FROM endpoints WHERE ep_id = $1")
                .bind(r.ep.as_str())
                .fetch_one(&r.pool)
                .await
                .unwrap();
        assert!(sqlx::Row::get::<bool, _>(&row, "seen"));
        clean(&r).await;
    }

    fn keyset_req() -> EpRequest {
        EpRequest::KeysetGet {
            reason: proto::ep::KeysetReason::First,
        }
    }

    async fn get_set(r: &Rig) -> (String, Vec<[u8; 32]>) {
        match ask(r, keyset_req()).await {
            EpReply::KeysetOk {
                set_id,
                keys_wrapped_ep,
                ..
            } => {
                let kek = SeedSource::new(SEED).kek(EP_ROLE, r.ep.as_str());
                let keys = KeyWrapper::new(kek)
                    .unwrap(&hex::decode(keys_wrapped_ep).unwrap())
                    .unwrap();
                (set_id, keys)
            }
            other => panic!("{other:?}"),
        }
    }

    async fn login_with(r: &Rig, set_id: &str, idx: u32, key: &[u8; 32]) -> EpReply {
        let nonce = match ask(r, EpRequest::AuthStart).await {
            EpReply::AuthChallenge { nonce, .. } => nonce,
            other => return other,
        };
        let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
        m.update(&STANDARD.decode(&nonce).unwrap());
        m.update(r.ep.as_str().as_bytes());
        let req = EpRequest::AuthAnswer {
            mac: hex::encode(m.finalize().into_bytes()),
            nonce,
            set_id: set_id.to_string(),
            idx,
        };
        ask(r, req).await
    }

    async fn stored_sets(r: &Rig) -> i64 {
        let q = "SELECT count(*) AS n FROM key_sets WHERE ep_id = $1";
        let row = sqlx::query(q)
            .bind(r.ep.as_str())
            .fetch_one(&r.pool)
            .await
            .unwrap();
        sqlx::Row::get(&row, "n")
    }

    #[tokio::test]
    async fn first() {
        let r = build(false, Mode::Real).await;
        match ask(&r, keyset_req()).await {
            EpReply::KeysetOk {
                set_id,
                idx,
                ttl_s,
                generated_at,
                expires_at,
                ..
            } => {
                assert!(set_id.starts_with("s-"));
                assert_eq!(idx, 0);
                assert_eq!(ttl_s, 1500);
                let at = |s: &str| {
                    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                        .unwrap()
                        .unix_timestamp()
                };
                assert_eq!(at(&expires_at) - at(&generated_at), 1500);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(stored_sets(&r).await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn cycle() {
        let r = build(false, Mode::Real).await;
        let (set, keys) = get_set(&r).await;
        assert_eq!(keys.len(), COUNT as usize);
        let want = EpReply::AuthResult {
            ok: true,
            keys_left: COUNT - 1,
            next_auth_s: 600,
        };
        assert_eq!(login_with(&r, &set, 0, &keys[0]).await, want);
        assert_eq!(
            code(&login_with(&r, &set, 0, &keys[0]).await),
            ErrorCode::KeyUsed
        );
        clean(&r).await;
    }

    #[tokio::test]
    async fn twice() {
        let r = build(false, Mode::Real).await;
        get_set(&r).await;
        assert_eq!(
            code(&ask(&r, keyset_req()).await),
            ErrorCode::TooManyKeysets
        );
        assert_eq!(stored_sets(&r).await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn low() {
        let r = build(false, Mode::Real).await;
        let (set, keys) = get_set(&r).await;
        login_with(&r, &set, 0, &keys[0]).await;
        login_with(&r, &set, 1, &keys[1]).await;
        assert_eq!(
            code(&ask(&r, keyset_req()).await),
            ErrorCode::TooManyKeysets
        );
        login_with(&r, &set, 2, &keys[2]).await;
        assert!(matches!(
            ask(&r, keyset_req()).await,
            EpReply::KeysetOk { .. }
        ));
        assert_eq!(stored_sets(&r).await, 2);
        clean(&r).await;
    }

    fn lost_req() -> EpRequest {
        EpRequest::KeysetGet {
            reason: KeysetReason::Lost,
        }
    }

    async fn active_sets(r: &Rig) -> i64 {
        let q = "SELECT count(*) AS n FROM key_sets WHERE ep_id = $1 AND state = 'active'";
        let row = sqlx::query(q)
            .bind(r.ep.as_str())
            .fetch_one(&r.pool)
            .await
            .unwrap();
        sqlx::Row::get(&row, "n")
    }

    #[tokio::test]
    async fn lost_keys() {
        let r = build(false, Mode::Real).await;
        let (old, _) = get_set(&r).await;
        let got = ask(&r, lost_req()).await;
        let EpReply::KeysetOk { set_id, .. } = got else {
            panic!("no new set: {got:?}");
        };
        assert_ne!(set_id, old);
        assert_eq!(stored_sets(&r).await, 2);
        assert_eq!(active_sets(&r).await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn lost_keys_audited() {
        let r = build(false, Mode::Real).await;
        get_set(&r).await;
        ask(&r, lost_req()).await;
        let q = "SELECT count(*) AS n FROM audit WHERE ep_id = $1 AND event = 'keyset.recovered'";
        let row = sqlx::query(q)
            .bind(r.ep.as_str())
            .fetch_one(&r.pool)
            .await
            .unwrap();
        assert_eq!(sqlx::Row::get::<i64, _>(&row, "n"), 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn lost_keys_capped() {
        let r = build(false, Mode::Real).await;
        get_set(&r).await;
        let room = crate::keysets::MAX_SETS_IN_TTL_ON_RECOVERY - 1;
        for _ in 0..room {
            assert!(matches!(
                ask(&r, lost_req()).await,
                EpReply::KeysetOk { .. }
            ));
        }
        assert_eq!(code(&ask(&r, lost_req()).await), ErrorCode::TooManyKeysets);
        assert_eq!(active_sets(&r).await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn lost_keys_suspended() {
        let r = build(false, Mode::Real).await;
        get_set(&r).await;
        r.eps
            .set_status(r.ep.as_str(), EndpointStatus::Suspended)
            .await
            .unwrap();
        assert_eq!(code(&ask(&r, lost_req()).await), ErrorCode::Suspended);
        assert_eq!(active_sets(&r).await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn locked_out() {
        let r = build(false, Mode::Real).await;
        r.eps
            .set_status(r.ep.as_str(), EndpointStatus::Suspended)
            .await
            .unwrap();
        assert_eq!(code(&ask(&r, keyset_req()).await), ErrorCode::Suspended);
        assert_eq!(stored_sets(&r).await, 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn regional_down() {
        let r = build(false, Mode::Down).await;
        assert_eq!(
            code(&ask(&r, keyset_req()).await),
            ErrorCode::UpstreamUnavailable
        );
        assert_eq!(stored_sets(&r).await, 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn garbage() {
        let r = build(false, Mode::Garbage).await;
        assert_eq!(
            code(&ask(&r, keyset_req()).await),
            ErrorCode::UpstreamUnavailable
        );
        assert_eq!(stored_sets(&r).await, 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn short_set() {
        let r = build(false, Mode::Short).await;
        assert_eq!(
            code(&ask(&r, keyset_req()).await),
            ErrorCode::UpstreamUnavailable
        );
        assert_eq!(stored_sets(&r).await, 0);
        clean(&r).await;
    }

    #[tokio::test]
    async fn noted() {
        let r = build(false, Mode::Real).await;
        let (set, _) = get_set(&r).await;
        let row =
            sqlx::query("SELECT detail FROM audit WHERE ep_id = $1 AND event = 'keyset.issued'")
                .bind(r.ep.as_str())
                .fetch_one(&r.pool)
                .await
                .unwrap();
        assert_eq!(sqlx::Row::get::<String, _>(&row, "detail"), set);
        clean(&r).await;
    }

    const POLICY_KEY: [u8; 32] = [4; 32];

    fn seal(ver: u64) -> proto::policy::SignedBundle {
        let body = serde_json::to_string(&sample(TENANT, ver)).unwrap();
        proto::policy::SignedBundle {
            ver,
            sig: common::sign::sign(&POLICY_KEY, &body),
            body,
        }
    }

    fn put_signed(r: &Rig, ver: u64) {
        let key = common::sign::public_hex(&POLICY_KEY);
        r.bundles.put_signed(&key, seal(ver)).unwrap();
    }

    const MEMBERS: usize = 2000;
    const MIN_RATIO: usize = 3;

    fn put_big(r: &Rig, ver: u64) {
        let mut b = sample(TENANT, ver);
        let ids = (1..=MEMBERS).map(|n| format!("ep-{n:04}")).collect();
        b.groups.insert("finance".into(), ids);
        let body = serde_json::to_string(&b).unwrap();
        let signed = proto::policy::SignedBundle {
            ver,
            sig: common::sign::sign(&POLICY_KEY, &body),
            body,
        };
        let key = common::sign::public_hex(&POLICY_KEY);
        r.bundles.put_signed(&key, signed).unwrap();
    }

    async fn acked(r: &Rig) -> i64 {
        sqlx::query_scalar("SELECT policy_ver_acked FROM endpoints WHERE ep_id = $1")
            .bind(r.ep.as_str())
            .fetch_one(&r.pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bundle_small() {
        let r = rig().await;
        put_signed(&r, VER + 1);
        match ask(
            &r,
            EpRequest::PolicyGet {
                have_ver: VER,
                gz: true,
            },
        )
        .await
        {
            EpReply::PolicyBundle { enc, body, .. } => {
                assert_eq!(enc, None);
                assert!(body.starts_with('{'));
            }
            other => panic!("{other:?}"),
        }
        clean(&r).await;
    }

    #[tokio::test]
    async fn bundle_gz() {
        let r = rig().await;
        put_big(&r, VER + 1);
        match ask(
            &r,
            EpRequest::PolicyGet {
                have_ver: VER,
                gz: true,
            },
        )
        .await
        {
            EpReply::PolicyBundle { body, sig, enc, .. } => {
                assert_eq!(enc.as_deref(), Some(squeeze::GZIP));
                let plain = squeeze::unpack(&body).unwrap();
                let key = common::sign::public_hex(&POLICY_KEY);
                assert!(common::sign::verify(&key, &plain, &sig));
                assert!(body.len() * MIN_RATIO < plain.len());
            }
            other => panic!("{other:?}"),
        }
        match ask(
            &r,
            EpRequest::PolicyGet {
                have_ver: VER,
                gz: false,
            },
        )
        .await
        {
            EpReply::PolicyBundle { body, enc, .. } => {
                assert_eq!(enc, None);
                assert!(body.starts_with('{'));
            }
            other => panic!("{other:?}"),
        }
        clean(&r).await;
    }

    #[tokio::test]
    async fn bundle_new() {
        let r = rig().await;
        put_signed(&r, VER + 1);
        match ask(
            &r,
            EpRequest::PolicyGet {
                have_ver: VER,
                gz: false,
            },
        )
        .await
        {
            EpReply::PolicyBundle { ver, body, sig, .. } => {
                assert_eq!(ver, VER + 1);
                let key = common::sign::public_hex(&POLICY_KEY);
                assert!(common::sign::verify(&key, &body, &sig));
            }
            other => panic!("{other:?}"),
        }
        clean(&r).await;
    }

    #[tokio::test]
    async fn bundle_same() {
        let r = rig().await;
        put_signed(&r, VER + 1);
        let req = EpRequest::PolicyGet {
            have_ver: VER + 1,
            gz: false,
        };
        assert_eq!(ask(&r, req).await, EpReply::NotModified);
        clean(&r).await;
    }

    #[tokio::test]
    async fn bundle_unsigned() {
        let r = rig().await;
        let req = EpRequest::PolicyGet {
            have_ver: 0,
            gz: false,
        };
        assert_eq!(ask(&r, req).await, EpReply::NotModified);
        clean(&r).await;
    }

    #[tokio::test]
    async fn ack_kept() {
        let r = rig().await;
        assert_eq!(acked(&r).await, 0);
        let up = EpRequest::PolicyAck { ver: VER + 1 };
        assert_eq!(ask(&r, up).await, EpReply::StatusOk);
        assert_eq!(acked(&r).await, (VER + 1) as i64);
        let old = EpRequest::PolicyAck { ver: 1 };
        assert_eq!(ask(&r, old).await, EpReply::StatusOk);
        assert_eq!(acked(&r).await, (VER + 1) as i64);
        clean(&r).await;
    }

    #[tokio::test]
    async fn ack_timed() {
        let r = rig().await;
        r.h.acks().started(TENANT, VER + 1);
        ask(&r, EpRequest::PolicyAck { ver: VER + 1 }).await;
        assert!(r.h.acks().took(TENANT, VER + 1).is_some());
        clean(&r).await;
    }

    #[tokio::test]
    async fn quiet_when_paused() {
        let r = rig().await;
        r.eps
            .set_status(r.ep.as_str(), EndpointStatus::Suspended)
            .await
            .unwrap();
        put_signed(&r, VER + 1);
        let get = EpRequest::PolicyGet {
            have_ver: 0,
            gz: false,
        };
        assert_eq!(code(&ask(&r, get).await), ErrorCode::Suspended);
        let ack = EpRequest::PolicyAck { ver: VER + 1 };
        assert_eq!(code(&ask(&r, ack).await), ErrorCode::Suspended);
        assert_eq!(ask(&r, EpRequest::SuspendAck).await, EpReply::StatusOk);
        assert_eq!(acked(&r).await, 0);
        clean(&r).await;
    }

    const REMOTE_COUNT: u32 = 10;
    const NEW_CERT: &str = "new-cert";
    const NEW_SERIAL: &str = "0c";
    const NEW_NOT_AFTER: u64 = 99;
    const FAR_BASE: u32 = 40_000;
    const FAR_TENANT: &str = "T2";
    const IDLE_S: u64 = 1800;
    const GRANT_LIFE_S: u64 = 3600;

    async fn far(r: &Rig, tenant: &str) -> (String, String) {
        let n = FAR_BASE + NEXT.fetch_add(1, Ordering::Relaxed);
        let id = format!("ep-{n}");
        r.eps.add(&id, tenant, "0b").await.unwrap();
        (id.clone(), common::addr::for_ep(&id).unwrap())
    }

    async fn drop_far(r: &Rig, id: &str) {
        sqlx::query("DELETE FROM endpoints WHERE ep_id = $1")
            .bind(id)
            .execute(&r.pool)
            .await
            .unwrap();
    }

    fn pair(r: &Rig, far: &str, allow: bool) {
        let mut b = sample(TENANT, VER);
        b.groups.insert("a".into(), vec![r.ep.as_str().into()]);
        b.groups.insert("b".into(), vec![far.into()]);
        b.peers.push(proto::policy::PeerRule {
            from: "a".into(),
            to: "b".into(),
            allow,
            idle_s: Some(IDLE_S),
        });
        r.bundles.put(b);
    }

    fn lookup(addr: &str) -> EpRequest {
        EpRequest::PeerLookup { addr: addr.into() }
    }

    #[tokio::test]
    async fn peer_ok() {
        let r = rig().await;
        let (id, addr) = far(&r, TENANT).await;
        pair(&r, &id, true);
        match ask(&r, lookup(&addr)).await {
            EpReply::PeerOk {
                ep_id,
                tenant,
                allow,
                idle_s,
                ..
            } => {
                assert_eq!(ep_id, id);
                assert_eq!(tenant, TENANT);
                assert!(allow);
                assert_eq!(idle_s, Some(IDLE_S));
            }
            other => panic!("{other:?}"),
        }
        drop_far(&r, &id).await;
        clean(&r).await;
    }

    #[tokio::test]
    async fn peer_no_rule() {
        let r = rig().await;
        let (id, addr) = far(&r, TENANT).await;
        pair(&r, &id, false);
        assert_eq!(code(&ask(&r, lookup(&addr)).await), ErrorCode::PeerDenied);
        drop_far(&r, &id).await;
        clean(&r).await;
    }

    #[tokio::test]
    async fn peer_unknown() {
        let r = rig().await;
        assert_eq!(code(&ask(&r, lookup("junk")).await), ErrorCode::PeerDenied);
        let gone = common::addr::for_ep("ep-65000").unwrap();
        assert_eq!(code(&ask(&r, lookup(&gone)).await), ErrorCode::PeerDenied);
        clean(&r).await;
    }

    #[tokio::test]
    async fn peer_paused() {
        let r = rig().await;
        let (id, addr) = far(&r, TENANT).await;
        pair(&r, &id, true);
        r.eps
            .set_status(&id, EndpointStatus::Suspended)
            .await
            .unwrap();
        assert_eq!(code(&ask(&r, lookup(&addr)).await), ErrorCode::PeerDenied);
        drop_far(&r, &id).await;
        clean(&r).await;
    }

    fn grant(to_tenant: &str, from: &str, to: &str) -> proto::policy::Grant {
        proto::policy::Grant {
            to_tenant: to_tenant.into(),
            from: from.into(),
            to: to.into(),
            expires: now_s() + GRANT_LIFE_S,
        }
    }

    fn cross(r: &Rig, far: &str, both: bool) {
        let mut mine = sample(TENANT, VER);
        mine.groups.insert("a".into(), vec![r.ep.as_str().into()]);
        mine.cross_tenant.push(grant(FAR_TENANT, "a", "b"));
        r.bundles.put(mine);
        let mut theirs = sample(FAR_TENANT, VER);
        theirs.groups.insert("b".into(), vec![far.into()]);
        if both {
            theirs.cross_tenant.push(grant(TENANT, "b", "a"));
        }
        r.bundles.put(theirs);
    }

    #[tokio::test]
    async fn peer_cross() {
        let r = rig().await;
        let (id, addr) = far(&r, FAR_TENANT).await;
        cross(&r, &id, true);
        assert!(matches!(
            ask(&r, lookup(&addr)).await,
            EpReply::PeerOk { .. }
        ));
        drop_far(&r, &id).await;
        clean(&r).await;
    }

    #[tokio::test]
    async fn peer_one_grant() {
        let r = rig().await;
        let (id, addr) = far(&r, FAR_TENANT).await;
        cross(&r, &id, false);
        assert_eq!(code(&ask(&r, lookup(&addr)).await), ErrorCode::NoGrant);
        drop_far(&r, &id).await;
        clean(&r).await;
    }

    fn csr_for(cn: &str) -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::default();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.serialize_request(&key).unwrap().pem().unwrap()
    }

    async fn serial(r: &Rig) -> String {
        sqlx::query_scalar("SELECT cert_serial FROM endpoints WHERE ep_id = $1")
            .bind(r.ep.as_str())
            .fetch_one(&r.pool)
            .await
            .unwrap()
    }

    async fn events(r: &Rig, event: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit WHERE ep_id = $1 AND event = $2")
            .bind(r.ep.as_str())
            .bind(event)
            .fetch_one(&r.pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn cert_ok() {
        let r = rig().await;
        let csr = csr_for(r.ep.as_str());
        match ask(&r, EpRequest::CertRenew { csr }).await {
            EpReply::CertOk { cert, not_after } => {
                assert_eq!(cert, NEW_CERT);
                assert_eq!(not_after, NEW_NOT_AFTER);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(serial(&r).await, NEW_SERIAL);
        assert_eq!(events(&r, "cert.renew").await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn cert_other_name() {
        let r = rig().await;
        let csr = csr_for("ep-0001");
        assert_eq!(
            code(&ask(&r, EpRequest::CertRenew { csr }).await),
            ErrorCode::CsrMismatch
        );
        assert_eq!(serial(&r).await, "0a");
        assert_eq!(events(&r, "cert.denied").await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn cert_paused() {
        let r = rig().await;
        r.eps
            .set_status(r.ep.as_str(), EndpointStatus::Suspended)
            .await
            .unwrap();
        let csr = csr_for(r.ep.as_str());
        assert_eq!(
            code(&ask(&r, EpRequest::CertRenew { csr }).await),
            ErrorCode::Suspended
        );
        clean(&r).await;
    }

    fn remote_pair(r: &Rig, k: u32, allow: bool) {
        let mut b = sample(TENANT, VER);
        b.groups.insert("a".into(), vec![r.ep.as_str().into()]);
        b.groups
            .insert("b".into(), vec![common::addr::remote_id(k)]);
        b.peers.push(proto::policy::PeerRule {
            from: "a".into(),
            to: "b".into(),
            allow,
            idle_s: None,
        });
        r.bundles.put(b);
    }

    #[tokio::test]
    async fn far_ok() {
        let r = rig().await;
        remote_pair(&r, 3, true);
        let addr = common::addr::for_remote(3).unwrap();
        match ask(&r, lookup(&addr)).await {
            EpReply::PeerOk { ep_id, tenant, .. } => {
                assert_eq!(ep_id, "rep-0003");
                assert_eq!(tenant, TENANT);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(events(&r, "peer.ok").await, 1);
        clean(&r).await;
    }

    #[tokio::test]
    async fn far_no_rule() {
        let r = rig().await;
        remote_pair(&r, 3, false);
        let addr = common::addr::for_remote(3).unwrap();
        assert_eq!(code(&ask(&r, lookup(&addr)).await), ErrorCode::PeerDenied);
        clean(&r).await;
    }

    #[tokio::test]
    async fn far_unknown() {
        let r = rig().await;
        remote_pair(&r, 3, true);
        let addr = common::addr::for_remote(REMOTE_COUNT).unwrap();
        assert_eq!(code(&ask(&r, lookup(&addr)).await), ErrorCode::PeerDenied);
        clean(&r).await;
    }
}
