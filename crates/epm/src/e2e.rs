use crate::auth::Authenticator;
use crate::bundles::tests::sample;
use crate::bundles::MemBundles;
use crate::endpoints::{EndpointStore, PgEndpoints};
use crate::failures::RedisFailures;
use crate::handler::CellHandler;
use crate::keysets::KeysetService;
use crate::ledger::PgLedger;
use crate::nonce::RedisNonceStore;
use crate::push::{fanout_policy, Acks, Registry};
use crate::regional::RegionalClient;
use crate::register::RegisterHandler;
use crate::tls_server::{app_with, serve, HANDSHAKE_TIMEOUT};
use crate::verify::SoftVerifier;
use axum::body::Body;
use axum::http::Request;
use axum::Router;
use common::client::HttpClient;
use common::config::Settings;
use common::tls;
use eki_stub::source::{KeySource, SeedSource, CELL_ROLE, EP_ROLE};
use http_body_util::BodyExt;
use proto::ep::{Device, EpReply, RegisterReply};
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{KeysetReply, KeysetReq, RegisterReq};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rcp_stub::ca::TestCa;
use sim_ep::agent::{now_s, Agent, Settings as AgentSettings};
use sim_ep::identity::new_identity;
use sim_ep::link::Link;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
const HOST: &str = "127.0.0.1";
const SERVER_NAME: &str = "epm.cell.test";
const CELL: &str = "cell-1";
const TENANT: &str = "T1";
const SEED: &[u8] = b"e2e-seed";
const WAIT: Duration = Duration::from_secs(5);
const FAST: Duration = Duration::from_millis(150);
const CERT_LIFE_S: u64 = 3600;
const NONCE_TTL: u64 = 30;
const THRESHOLD: u32 = 2;
const ROUNDS: u32 = 3;
const POLICY_SEED: common::sign::Seed = [11; 32];
const RUN: Duration = Duration::from_secs(4);

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Regional {
    ca: TestCa,
    eki: Router,
    ep_id: String,
}

impl RegionalClient for Regional {
    async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
        let issued = self
            .ca
            .issue(&req.csr, &self.ep_id, now_s())
            .map_err(|e| ErrorReply::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        Ok(RegisterReply {
            ep_id: self.ep_id.clone(),
            tenant: TENANT.into(),
            client_cert: issued.cert_pem,
            ca_chain: self.ca.ca_pem(),
            cells: vec![req.cell.clone()],
            policy_ver: 1,
        })
    }

    async fn keyset(&self, req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
        let http = Request::post("/eki/v1/keysets")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(req).unwrap()))
            .unwrap();
        let res = self.eki.clone().oneshot(http).await.unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        Ok(serde_json::from_slice(&bytes).unwrap())
    }
}

struct Cell {
    addr: SocketAddr,
    server_ca: String,
    client_ca: String,
    ep_id: String,
    eps: PgEndpoints,
    bundles: Arc<MemBundles>,
    registry: Registry,
    acks: Arc<Acks>,
}

fn make_ca() -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, "server ca");
    (p.self_signed(&key).unwrap(), key)
}

async fn start_cell() -> Cell {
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
    let verifier = Arc::new(SoftVerifier::new());
    let auth = Authenticator::new(
        nonces,
        verifier.clone(),
        ledger.clone(),
        NONCE_TTL,
        cfg.auth.nonce_bytes,
    );
    let ep_id = format!(
        "ep-e2e-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let make_regional = || Regional {
        ca: TestCa::new("client ca", CERT_LIFE_S).unwrap(),
        eki: eki_stub::api::router(Arc::new(eki_stub::api::App {
            source: SeedSource::new(SEED),
            clock: now_s,
        })),
        ep_id: ep_id.clone(),
    };
    let regional = make_regional();
    let client_ca = regional.ca.ca_pem();
    let kek = SeedSource::new(SEED).kek(CELL_ROLE, CELL);
    let keysets = KeysetService::new(make_regional_keys(&ep_id), verifier, ledger, CELL, kek);
    let bundles = Arc::new(MemBundles::new());
    let mut b = sample(TENANT, 1);
    b.keys.threshold = THRESHOLD;
    bundles.put(b);
    let handler = CellHandler::new(
        eps.clone(),
        failures,
        auth,
        keysets,
        bundles.clone(),
        now_s,
        NONCE_TTL,
    );
    let acks = handler.acks();
    let registry = Registry::default();
    let (server_ca, server_ca_key) = make_ca();
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![SERVER_NAME.to_string()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, SERVER_NAME);
    let cert = p.signed_by(&key, &server_ca, &server_ca_key).unwrap();
    let tls_cfg = tls::server_config(
        client_ca.as_bytes(),
        cert.pem().as_bytes(),
        key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let reg = Arc::new(RegisterHandler::new(regional, CELL));
    let app = app_with(reg, Arc::new(handler), registry.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(
        listener,
        TlsAcceptor::from(tls_cfg),
        app,
        HANDSHAKE_TIMEOUT,
    ));
    Cell {
        addr,
        server_ca: server_ca.pem(),
        client_ca,
        ep_id,
        eps,
        bundles,
        registry,
        acks,
    }
}

fn make_regional_keys(ep_id: &str) -> Regional {
    Regional {
        ca: TestCa::new("unused", CERT_LIFE_S).unwrap(),
        eki: eki_stub::api::router(Arc::new(eki_stub::api::App {
            source: SeedSource::new(SEED),
            clock: now_s,
        })),
        ep_id: ep_id.to_string(),
    }
}

async fn clean(c: &Cell) {
    let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
    let opts = sqlx::postgres::PgConnectOptions::new()
        .host(HOST)
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with(opts)
        .await
        .unwrap();
    for q in [
        "DELETE FROM kauth WHERE set_id IN (SELECT set_id FROM key_sets WHERE ep_id = $1)",
        "DELETE FROM key_sets WHERE ep_id = $1",
        "DELETE FROM audit WHERE ep_id = $1",
        "DELETE FROM endpoints WHERE ep_id = $1",
    ] {
        sqlx::query(q).bind(&c.ep_id).execute(&pool).await.unwrap();
    }
}

async fn enroll(c: &Cell) -> Agent {
    enroll_with(c).await.0
}

fn agent_settings(c: &Cell) -> AgentSettings {
    AgentSettings {
        ep_id: c.ep_id.clone(),
        kek: SeedSource::new(SEED).kek(EP_ROLE, &c.ep_id),
        threshold: THRESHOLD,
        step_wait: WAIT,
        auth_every: Some(FAST),
        policy_pub: common::sign::public_hex(&POLICY_SEED),
        peer: None,
        renew: None,
        retry: common::config::Retry::default(),
        slots: false,
    }
}

async fn enroll_with(c: &Cell) -> (Agent, Arc<tokio_rustls::rustls::ClientConfig>) {
    let id = new_identity().unwrap();
    let http_cfg = tls::client_config(c.server_ca.as_bytes(), None).unwrap();
    let http = HttpClient::tls(c.addr, http_cfg, SERVER_NAME, WAIT).unwrap();
    let body = proto::ep::RegisterRequest {
        token: "tok".into(),
        csr: id.csr_pem.clone(),
        device: Device {
            os: "linux".into(),
            agent_ver: "sim".into(),
            host: "h".into(),
        },
    };
    let got: RegisterReply = http.call("/v1/register", &body).await.unwrap();
    assert_eq!(got.ep_id, c.ep_id);
    c.eps.add(&got.ep_id, &got.tenant, "0a").await.unwrap();
    let cfg = tls::client_config(
        c.server_ca.as_bytes(),
        Some((got.client_cert.as_bytes(), id.key_pem.as_bytes())),
    )
    .unwrap();
    let link = Link::open(c.addr, cfg.clone(), SERVER_NAME, WAIT)
        .await
        .unwrap();
    let _ = &c.client_ca;
    (Agent::new(agent_settings(c), link), cfg)
}

#[tokio::test]
async fn loop_runs() {
    common::metrics::testing::handle();
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    a.run(ROUNDS).await.unwrap();
    assert_eq!(a.stats.ok, ROUNDS as u64);
    assert_eq!(a.stats.failed, 0);
    assert_eq!(a.stats.keysets, 1);
    assert_eq!(a.keys_left(), 5 - ROUNDS);
    for kind in ["hello", "auth.start", "auth.answer", "keyset.get"] {
        for dir in ["in", "reply"] {
            let n = common::metrics::testing::total(&[
                ("module", "epm"),
                ("type", kind),
                ("dir", dir),
                ("result", "ok"),
            ]);
            assert!(n >= 1, "{kind} {dir}");
        }
    }
    clean(&c).await;
}

#[tokio::test]
async fn replay() {
    common::metrics::testing::handle();
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    a.run(1).await.unwrap();
    match a.resend_last().await.unwrap() {
        EpReply::Error(e) => assert_eq!(e.code, ErrorCode::NonceUnknown),
        other => panic!("{other:?}"),
    }
    let errors = common::metrics::testing::total(&[
        ("module", "epm"),
        ("type", "auth.answer"),
        ("dir", "reply"),
        ("result", "error"),
    ]);
    assert!(errors >= 1);
    clean(&c).await;
}

#[tokio::test]
async fn reuse() {
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    a.run(1).await.unwrap();
    match a.reuse_first().await.unwrap() {
        EpReply::Error(e) => assert_eq!(e.code, ErrorCode::KeyUsed),
        other => panic!("{other:?}"),
    }
    clean(&c).await;
}

#[tokio::test]
async fn refill() {
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    a.run(5).await.unwrap();
    assert_eq!(a.stats.ok, 5);
    assert!(a.stats.keysets >= 2);
    clean(&c).await;
}

fn sealed(ver: u64) -> proto::policy::SignedBundle {
    let body = serde_json::to_string(&sample(TENANT, ver)).unwrap();
    proto::policy::SignedBundle {
        ver,
        sig: common::sign::sign(&POLICY_SEED, &body),
        body,
    }
}

async fn attached(c: &Cell) {
    for _ in 0..200 {
        if c.registry.holds(&c.ep_id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("session never registered");
}

async fn pool_of() -> sqlx::PgPool {
    let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
    let opts = sqlx::postgres::PgConnectOptions::new()
        .host(HOST)
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    sqlx::postgres::PgPoolOptions::new()
        .connect_with(opts)
        .await
        .unwrap()
}

async fn greeted(c: &Cell) {
    let pool = pool_of().await;
    for _ in 0..200 {
        let seen: bool =
            sqlx::query_scalar("SELECT last_seen IS NOT NULL FROM endpoints WHERE ep_id = $1")
                .bind(&c.ep_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        if seen {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("hello never arrived");
}

async fn acked_ver(c: &Cell) -> i64 {
    let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
    let opts = sqlx::postgres::PgConnectOptions::new()
        .host(HOST)
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with(opts)
        .await
        .unwrap();
    sqlx::query_scalar("SELECT policy_ver_acked FROM endpoints WHERE ep_id = $1")
        .bind(&c.ep_id)
        .fetch_one(&pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn push_policy() {
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    let until = tokio::time::Instant::now() + RUN;
    let task = tokio::spawn(async move {
        let _ = a.run_until(until).await;
        a
    });
    attached(&c).await;
    greeted(&c).await;
    let key = common::sign::public_hex(&POLICY_SEED);
    c.bundles.put_signed(&key, sealed(9)).unwrap();
    let sent = fanout_policy(&c.registry, &c.acks, TENANT, 9);
    assert_eq!(sent.sent, 1);
    let a = task.await.unwrap();
    assert_eq!(a.policy_ver(), 9);
    assert_eq!(a.stats.policy_acks, 1);
    assert_eq!(a.stats.last_acked_ver, 9);
    assert_eq!(a.stats.policy_rejected, 0);
    assert_eq!(acked_ver(&c).await, 9);
    assert!(c.acks.took(TENANT, 9).is_some());
    clean(&c).await;
}

#[tokio::test]
async fn push_forged() {
    let c = start_cell().await;
    let mut a = enroll(&c).await;
    let until = tokio::time::Instant::now() + RUN;
    let task = tokio::spawn(async move {
        let _ = a.run_until(until).await;
        a
    });
    attached(&c).await;
    greeted(&c).await;
    let other = common::sign::public_hex(&[12; 32]);
    c.bundles.put_signed(&other, sealed(9)).unwrap_err();
    let mut forged = sealed(9);
    forged.sig = common::sign::sign(&[12; 32], &forged.body);
    let key = common::sign::public_hex(&[12; 32]);
    c.bundles.put_signed(&key, forged).unwrap();
    fanout_policy(&c.registry, &c.acks, TENANT, 9);
    let a = task.await.unwrap();
    assert_eq!(a.policy_ver(), 0);
    assert_eq!(a.stats.policy_acks, 0);
    assert_eq!(a.stats.policy_rejected, 1);
    clean(&c).await;
}

#[tokio::test]
async fn push_suspend() {
    let c = start_cell().await;
    let (mut a, cfg) = enroll_with(&c).await;
    let until = tokio::time::Instant::now() + RUN;
    let task = tokio::spawn(async move {
        let out = a.run_until(until).await;
        (a, out)
    });
    attached(&c).await;
    greeted(&c).await;
    c.eps
        .set_status(&c.ep_id, proto::admin::EndpointStatus::Suspended)
        .await
        .unwrap();
    let why = proto::ep::EpPush::Suspend {
        reason: "test".into(),
    };
    assert!(c.registry.push_ep(&c.ep_id, why));
    let (a, out) = task.await.unwrap();
    assert!(out.is_ok());
    assert!(a.suspended());
    assert!(a.stats.suspended_at_ms.is_some());
    let link = Link::open(c.addr, cfg, SERVER_NAME, WAIT).await.unwrap();
    let mut again = Agent::new(agent_settings(&c), link);
    let err = again.hello().await.unwrap_err();
    assert!(matches!(
        err,
        sim_ep::agent::AgentError::Refused(ErrorCode::Suspended)
    ));
    clean(&c).await;
}

#[tokio::test]
async fn restart_loses_keys() {
    common::metrics::testing::handle();
    let c = start_cell().await;
    let (mut a, cfg) = enroll_with(&c).await;
    a.run(1).await.unwrap();
    assert_eq!(a.stats.recovered, 0);
    let link = Link::open(c.addr, cfg, SERVER_NAME, WAIT).await.unwrap();
    let mut again = Agent::new(agent_settings(&c), link);
    again.run(1).await.unwrap();
    assert_eq!(again.stats.recovered, 1);
    assert_eq!(again.stats.ok, 1);
    assert_eq!(again.stats.failed, 0);
    clean(&c).await;
}
