use common::client::HttpClient;
use common::config::Settings;
use common::metrics;
use common::pki::{acceptor, read, CA_CERT, CLIENTS_CA, EPM_CERT, EPM_KEY, POLICY_PUB};
use eki_stub::seed;
use eki_stub::source::{KeySource, SeedSource, CELL_ROLE};
use epm::admit::Admit;
use epm::auth::Authenticator;
use epm::bundles::{from_settings, MemBundles};
use epm::endpoints::PgEndpoints;
use epm::enroll::Enrolling;
use epm::failures::RedisFailures;
use epm::gateway::GatewayClient;
use epm::handler::CellHandler;
use epm::keysets::KeysetService;
use epm::ledger::PgLedger;
use epm::nonce::RedisNonceStore;
use epm::policy::Policy;
use epm::push::Registry;
use epm::register::RegisterHandler;
use epm::subscriber::Subscriber;
use epm::tls_server::{app_with, serve, HANDSHAKE_TIMEOUT};
use epm::verify::{Share, SoftVerifier};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const DB_HOST: &str = "127.0.0.1";
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const GATEWAY_WAIT: Duration = Duration::from_secs(10);
const LAB_TENANT: &str = "T1";
const LAB_POLICY_VER: u64 = 1;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(|| DEFAULT_CONFIG.to_string());
    let bind: IpAddr = match args.next() {
        Some(ip) => ip.parse()?,
        None => Ipv4Addr::LOCALHOST.into(),
    };
    let cfg = Settings::load(Path::new(&path))?;
    let tls = acceptor(
        Path::new(&cfg.tls.dir),
        CLIENTS_CA,
        EPM_CERT,
        EPM_KEY,
        false,
    )?;
    let _ = CA_CERT;
    let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
    let endpoints = PgEndpoints::connect(DB_HOST, port, user, db)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let ledger = PgLedger::connect(DB_HOST, port, user, db)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let nonces = RedisNonceStore::connect(DB_HOST, cfg.db.redis_port)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let failures = RedisFailures::connect(DB_HOST, cfg.db.redis_port)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let seed = seed::load_or_create(Path::new(&cfg.run.data_dir))?;
    let cell_kek = SeedSource::new(&seed).kek(CELL_ROLE, &cfg.run.cell_id);
    let share = Share::connect(DB_HOST, cfg.db.redis_port, cell_kek)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let verifier = Arc::new(SoftVerifier::shared(share));
    let auth = Authenticator::new(
        nonces,
        verifier.clone(),
        ledger.clone(),
        cfg.auth.nonce_ttl_s,
        cfg.auth.nonce_bytes,
    );
    let gateway = HttpClient::plain(
        SocketAddr::from((GATEWAY_IP, cfg.ports.cgw_local)),
        GATEWAY_WAIT,
    );
    let keysets = KeysetService::new(
        GatewayClient::new(gateway.clone()),
        verifier,
        ledger,
        cfg.run.cell_id.clone(),
        cell_kek,
    );
    let bundles = Arc::new(MemBundles::new());
    bundles.put(from_settings(&cfg, LAB_TENANT, LAB_POLICY_VER));
    let handler = CellHandler::new(
        endpoints.clone(),
        failures,
        auth,
        keysets,
        bundles.clone(),
        now_s,
        cfg.auth.nonce_ttl_s,
    )
    .with_policy(Policy::remote(
        HttpClient::plain(SocketAddr::from((GATEWAY_IP, cfg.ports.cpol)), GATEWAY_WAIT),
        cfg.policy.cpol_fallback_s,
        now_s,
    ));
    let registry = Registry::default();
    let public = String::from_utf8(read(Path::new(&cfg.tls.dir), POLICY_PUB)?)?;
    let subscriber = Subscriber::connect(
        DB_HOST,
        cfg.db.redis_port,
        endpoints.clone(),
        bundles,
        registry.clone(),
        handler.acks(),
        public.trim().into(),
    )
    .await
    .map_err(|e| e.0)?;
    let loaded = subscriber.load_all().await.map_err(|e| e.0)?;
    println!("loaded {loaded} signed bundles from redis");
    tokio::spawn(subscriber.run());
    let regional = Enrolling::new(GatewayClient::new(gateway), endpoints);
    let reg = Arc::new(RegisterHandler::new(regional, cfg.run.cell_id.clone()));
    metrics::install(SocketAddr::from((bind, cfg.ports.metrics_epm)))?;
    let addr = SocketAddr::from((bind, cfg.ports.epm_https));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("epm listening on {addr}");
    serve(
        listener,
        tls,
        app_with(
            reg,
            Arc::new(Admit::new(
                handler,
                cfg.admit.clone(),
                Duration::from_secs(cfg.auth.nonce_ttl_s),
            )),
            registry,
        ),
        HANDSHAKE_TIMEOUT,
    )
    .await;
    Ok(())
}
