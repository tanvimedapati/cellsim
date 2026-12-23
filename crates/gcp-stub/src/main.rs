use common::pki::{acceptor, CA_CERT, REGIONAL_CERT, REGIONAL_KEY};
use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
use gcp_stub::api::{flush, router, App};
use gcp_stub::regional::HttpRegional;
use gcp_stub::registry::Registry;
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/global.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const MODULE: &str = "gcp-stub";

#[derive(Deserialize)]
struct Seed {
    id: String,
    rcp: String,
    eki: String,
    tls_dir: String,
}

#[derive(Deserialize)]
struct Config {
    port: u16,
    tls_dir: String,
    state_file: String,
    credential_ttl_s: u64,
    region_wait_s: u64,
    queue_retry_s: u64,
    #[serde(default)]
    regions: Vec<Seed>,
}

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
    let cfg: Config = toml::from_str(&common::expand::env_in(&std::fs::read_to_string(&path)?)?)?;
    let tls = acceptor(
        Path::new(&cfg.tls_dir),
        CA_CERT,
        REGIONAL_CERT,
        REGIONAL_KEY,
        true,
    )?;
    let reg = Arc::new(Registry::open(Some(PathBuf::from(&cfg.state_file)))?);
    for s in &cfg.regions {
        reg.set_region(&s.id, &s.rcp, &s.eki)?;
    }
    let dirs: Vec<(String, String)> = cfg
        .regions
        .iter()
        .map(|s| (s.id.clone(), s.tls_dir.clone()))
        .collect();
    let regional = HttpRegional::load(&dirs, Duration::from_secs(cfg.region_wait_s))?;
    let app = App {
        reg: reg.clone(),
        regional: Arc::new(regional),
        ttl_s: cfg.credential_ttl_s,
        clock,
    };
    let retry = Duration::from_secs(cfg.queue_retry_s);
    let queue = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(retry).await;
            let sent = flush(&queue).await;
            if sent > 0 {
                println!("queue: issued {sent} waiting credentials");
            }
        }
    });
    let addr = SocketAddr::from((BIND_IP, cfg.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!(
        "gcp-stub listening on {addr} (mutual TLS), {} regions, {} tenants",
        reg.regions().len(),
        reg.tenants().len()
    );
    serve_tls(MODULE, listener, tls, router(app), HANDSHAKE_TIMEOUT).await;
    Ok(())
}
