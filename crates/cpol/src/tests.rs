use crate::api::{router, Api};
use crate::notify::{Notify, NotifyError};
use crate::store::{BundleStore, StoreError};
use crate::sync::BundleSync;
use crate::verify::{BundleVerifier, VerifyError};
use axum::routing::get;
use axum::Json;
use common::client::HttpClient;
use common::config::Settings;
use common::sign::{public_hex, sign, Seed, SEED_LEN};
use proto::admin::EndpointStatus;
use proto::error::ErrorCode;
use proto::policy::{Action, DecideCall, DecideReq, Decision, Facts, SignedBundle};
use proto::regional::{PolicyChangedNotice, CPOL_BUNDLE, CPOL_CHANGED, CPOL_DECIDE, RCP_POLICY};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

const LAB: &str = include_str!("../../../config/lab-1k.toml");
const SEED_BYTE: u8 = 7;
const OTHER_BYTE: u8 = 9;
const WAIT: Duration = Duration::from_secs(5);
const CLOCK: u64 = 1_000;
const TENANT: &str = "TC";
const EP: &str = "ep-0001";
const HTTP_OK: u16 = 200;
const HTTP_NOT_MODIFIED: u16 = 304;
const HTTP_NOT_FOUND: u16 = 404;
const HTTP_BAD: u16 = 400;
const HTTP_DOWN: u16 = 503;

fn seed(b: u8) -> Seed {
    [b; SEED_LEN]
}

fn signed_with(seed: &Seed, tenant: &str, ver: u64) -> SignedBundle {
    let cfg = Settings::parse(LAB, "lab-1k").unwrap();
    let bundle = common::policy::from_settings(&cfg, tenant, ver);
    let body = serde_json::to_string(&bundle).unwrap();
    SignedBundle {
        ver,
        sig: sign(seed, &body),
        body,
    }
}

fn signed(tenant: &str, ver: u64) -> SignedBundle {
    signed_with(&seed(SEED_BYTE), tenant, ver)
}

#[derive(Default, Clone)]
struct Mem(Arc<Mutex<Vec<(String, String)>>>);

impl Notify for Mem {
    async fn store(&self, key: &str, value: &str) -> Result<(), NotifyError> {
        self.0
            .lock()
            .unwrap()
            .push((format!("set {key}"), value.into()));
        Ok(())
    }

    async fn publish(&self, channel: &str, payload: &str) -> Result<(), NotifyError> {
        self.0
            .lock()
            .unwrap()
            .push((channel.into(), payload.into()));
        Ok(())
    }

    async fn has(&self, key: &str) -> Result<bool, NotifyError> {
        let want = format!("set {key}");
        Ok(self.0.lock().unwrap().iter().any(|(k, _)| *k == want))
    }
}

async fn serve(app: axum::Router) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

async fn fake_rcp(current: Arc<Mutex<SignedBundle>>) -> SocketAddr {
    let route = format!("{RCP_POLICY}/{{tenant}}");
    serve(axum::Router::new().route(
        &route,
        get(move || {
            let c = current.clone();
            async move { Json(c.lock().unwrap().clone()) }
        }),
    ))
    .await
}

fn clock() -> u64 {
    CLOCK
}

struct Rig {
    cpol: HttpClient,
    store: Arc<BundleStore>,
    sync: Arc<BundleSync<Mem>>,
    notes: Mem,
    served: Arc<Mutex<SignedBundle>>,
}

async fn rig(rcp_up: bool) -> Rig {
    let served = Arc::new(Mutex::new(signed(TENANT, 1)));
    let rcp_addr = if rcp_up {
        fake_rcp(served.clone()).await
    } else {
        "127.0.0.1:1".parse().unwrap()
    };
    let store = Arc::new(BundleStore::memory());
    let notes = Mem::default();
    let sync = Arc::new(BundleSync::new(
        HttpClient::plain(rcp_addr, WAIT),
        BundleVerifier::new(public_hex(&seed(SEED_BYTE))),
        store.clone(),
        notes.clone(),
    ));
    let api = Arc::new(Api::new(store.clone(), sync.clone(), clock));
    let addr = serve(router(api)).await;
    Rig {
        cpol: HttpClient::plain(addr, WAIT),
        store,
        sync,
        notes,
        served,
    }
}

fn call(tenant: &str, status: EndpointStatus, action: Action) -> Vec<u8> {
    serde_json::to_vec(&DecideCall {
        req: DecideReq {
            tenant: tenant.into(),
            ep_id: EP.into(),
            action,
            peer_ep: None,
            peer_tenant: None,
        },
        facts: Facts {
            enrolled: true,
            status,
            failures: 0,
            sets_in_ttl: 0,
            old_set_used_up: true,
            csr_matches: true,
            offline_s: 0,
        },
    })
    .unwrap()
}

async fn changed(r: &Rig, ver: u64) -> u16 {
    let body = serde_json::to_vec(&PolicyChangedNotice {
        tenant: TENANT.into(),
        ver,
    })
    .unwrap();
    r.cpol.post(CPOL_CHANGED, body).await.unwrap().status
}

async fn decide(r: &Rig, status: EndpointStatus, action: Action, tenant: &str) -> Decision {
    let raw = r
        .cpol
        .post(CPOL_DECIDE, call(tenant, status, action))
        .await
        .unwrap();
    assert_eq!(raw.status, HTTP_OK);
    serde_json::from_slice(&raw.body).unwrap()
}

#[tokio::test]
async fn older() {
    let s = BundleStore::memory();
    assert!(s.put(signed(TENANT, 2)).await.unwrap());
    assert_eq!(s.put(signed(TENANT, 1)).await, Err(StoreError::Older));
    assert_eq!(s.ver(TENANT), Some(2));
}

#[tokio::test]
async fn same() {
    let s = BundleStore::memory();
    assert!(s.put(signed(TENANT, 2)).await.unwrap());
    assert!(!s.put(signed(TENANT, 2)).await.unwrap());
}

#[tokio::test]
async fn junk() {
    let s = BundleStore::memory();
    let bad = SignedBundle {
        ver: 1,
        body: "not json".into(),
        sig: String::new(),
    };
    assert_eq!(s.put(bad).await, Err(StoreError::Body));
}

#[tokio::test]
async fn persists() {
    let cfg = Settings::parse(LAB, "lab-1k").unwrap();
    let opts = sqlx::postgres::PgConnectOptions::new()
        .host("127.0.0.1")
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    let pool = sqlx::PgPool::connect_with(opts).await.unwrap();
    let tenant = format!("CP{}", std::process::id());
    let first = BundleStore::open(pool.clone()).await.unwrap();
    first.put(signed(&tenant, 3)).await.unwrap();
    first.put(signed(&tenant, 4)).await.unwrap();
    let second = BundleStore::open(pool.clone()).await.unwrap();
    let got = second.ver(&tenant);
    sqlx::query("DELETE FROM policy_bundles WHERE tenant = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(got, Some(4));
}

#[test]
fn verified() {
    let v = BundleVerifier::new(public_hex(&seed(SEED_BYTE)));
    assert!(v.check(TENANT, 1, &signed(TENANT, 1)).is_ok());
    let forged = signed_with(&seed(OTHER_BYTE), TENANT, 1);
    assert_eq!(v.check(TENANT, 1, &forged), Err(VerifyError::Signature));
    assert_eq!(
        v.check("OTHER", 1, &signed(TENANT, 1)),
        Err(VerifyError::Mismatch)
    );
    assert_eq!(
        v.check(TENANT, 5, &signed(TENANT, 2)),
        Err(VerifyError::Older)
    );
}

#[tokio::test]
async fn pulled() {
    let r = rig(true).await;
    assert_eq!(changed(&r, 1).await, HTTP_OK);
    assert_eq!(r.store.ver(TENANT), Some(1));
    let notes = r.notes.0.lock().unwrap().clone();
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[0].0, format!("set bundle:{TENANT}"));
    assert_eq!(notes[1].0, format!("policy:{TENANT}"));
}

#[tokio::test]
async fn repeated() {
    let r = rig(true).await;
    assert_eq!(changed(&r, 1).await, HTTP_OK);
    assert_eq!(changed(&r, 1).await, HTTP_OK);
    assert_eq!(r.notes.0.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn healed() {
    let r = rig(true).await;
    changed(&r, 1).await;
    r.notes.0.lock().unwrap().clear();
    assert_eq!(r.sync.restore().await.unwrap(), 1);
    let notes = r.notes.0.lock().unwrap().clone();
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[0].0, format!("set bundle:{TENANT}"));
    assert_eq!(notes[1].0, format!("policy:{TENANT}"));
}

#[tokio::test]
async fn healthy() {
    let r = rig(true).await;
    changed(&r, 1).await;
    assert_eq!(r.sync.restore().await.unwrap(), 0);
    assert_eq!(r.notes.0.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn newer() {
    let r = rig(true).await;
    changed(&r, 1).await;
    *r.served.lock().unwrap() = signed(TENANT, 2);
    assert_eq!(changed(&r, 2).await, HTTP_OK);
    assert_eq!(r.store.ver(TENANT), Some(2));
    assert_eq!(r.notes.0.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn forged() {
    let r = rig(true).await;
    *r.served.lock().unwrap() = signed_with(&seed(OTHER_BYTE), TENANT, 1);
    assert_eq!(changed(&r, 1).await, HTTP_BAD);
    assert_eq!(r.store.ver(TENANT), None);
    assert!(r.notes.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn behind() {
    let r = rig(true).await;
    assert_eq!(changed(&r, 5).await, HTTP_BAD);
    assert_eq!(r.store.ver(TENANT), None);
}

#[tokio::test]
async fn down() {
    let r = rig(false).await;
    assert_eq!(changed(&r, 1).await, HTTP_DOWN);
}

#[tokio::test]
async fn bundle_route() {
    let r = rig(true).await;
    let path = format!("{CPOL_BUNDLE}/{TENANT}");
    assert_eq!(r.cpol.get(&path).await.unwrap().status, HTTP_NOT_FOUND);
    changed(&r, 1).await;
    let got = r.cpol.get(&path).await.unwrap();
    assert_eq!(got.status, HTTP_OK);
    let sb: SignedBundle = serde_json::from_slice(&got.body).unwrap();
    assert_eq!(sb.ver, 1);
    let same = r.cpol.get(&format!("{path}?have=1")).await.unwrap();
    assert_eq!(same.status, HTTP_NOT_MODIFIED);
    let old = r.cpol.get(&format!("{path}?have=0")).await.unwrap();
    assert_eq!(old.status, HTTP_OK);
}

#[tokio::test]
async fn decides() {
    let r = rig(true).await;
    changed(&r, 1).await;
    let ok = decide(&r, EndpointStatus::Active, Action::Auth, TENANT).await;
    assert!(ok.allow);
    assert_eq!(ok.policy_ver, 1);
    let no = decide(&r, EndpointStatus::Suspended, Action::Auth, TENANT).await;
    assert!(!no.allow);
    assert_eq!(no.reason, Some(ErrorCode::Suspended));
}

#[tokio::test]
async fn no_bundle() {
    let r = rig(true).await;
    let d = decide(&r, EndpointStatus::Active, Action::Auth, "NONE").await;
    assert!(!d.allow);
    assert_eq!(d.reason, Some(ErrorCode::PolicyStale));
}
