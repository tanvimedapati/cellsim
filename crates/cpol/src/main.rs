use common::client::HttpClient;
use common::config::Settings;
use common::metrics;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, POLICY_PUB, REGIONAL_NAME};
use common::tls;
use cpol::api::{router, Api};
use cpol::notify::RedisNotify;
use cpol::store::BundleStore;
use cpol::sync::BundleSync;
use cpol::verify::BundleVerifier;
use proto::policy::SignedBundle;
use sqlx::postgres::PgConnectOptions;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DB_HOST: &str = "127.0.0.1";
const UPSTREAM_WAIT: Duration = Duration::from_secs(10);
const LAB_TENANT: &str = "T1";
const LAB_POLICY_VER: u64 = 1;

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_CONFIG.to_string());
    let cfg = Settings::load(Path::new(&path))?;
    let dir = Path::new(&cfg.tls.dir);
    let (ca, cert, key) = (
        read(dir, CA_CERT)?,
        read(dir, CELL_CERT)?,
        read(dir, CELL_KEY)?,
    );
    let tls_cfg = tls::client_config(&ca, Some((&cert, &key)))?;
    let rcp = HttpClient::tls(
        SocketAddr::from((BIND_IP, cfg.ports.rcp_stub)),
        tls_cfg,
        REGIONAL_NAME,
        UPSTREAM_WAIT,
    )?;
    let opts = PgConnectOptions::new()
        .host(DB_HOST)
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    let pool = sqlx::PgPool::connect_with(opts).await?;
    let store = Arc::new(
        BundleStore::open(pool)
            .await
            .map_err(|e| format!("{e:?}"))?,
    );
    if store.ver(LAB_TENANT).is_none() {
        let first = common::policy::from_settings(&cfg, LAB_TENANT, LAB_POLICY_VER);
        let body = serde_json::to_string(&first)?;
        let signed = SignedBundle {
            ver: LAB_POLICY_VER,
            body,
            sig: String::new(),
        };
        store.put(signed).await.map_err(|e| format!("{e:?}"))?;
    }
    let notify = RedisNotify::connect(DB_HOST, cfg.db.redis_port)
        .await
        .map_err(|e| e.0)?;
    let public = String::from_utf8(read(dir, POLICY_PUB)?)?;
    let sync = Arc::new(BundleSync::new(
        rcp,
        BundleVerifier::new(public.trim().into()),
        store.clone(),
        notify,
    ));
    let every = std::time::Duration::from_secs(cfg.db.bundle_resync_s);
    let healer = sync.clone();
    tokio::spawn(async move {
        loop {
            match healer.restore().await {
                Ok(0) => {}
                Ok(n) => println!("restored {n} bundles to redis"),
                Err(e) => eprintln!("bundle restore failed: {e:?}"),
            }
            tokio::time::sleep(every).await;
        }
    });
    metrics::install(SocketAddr::from((BIND_IP, cfg.ports.metrics_cpol)))?;
    let addr = SocketAddr::from((BIND_IP, cfg.ports.cpol));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("cpol listening on {addr}");
    axum::serve(listener, router(Arc::new(Api::new(store, sync, clock)))).await?;
    Ok(())
}
