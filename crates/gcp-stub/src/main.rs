use common::pki::{acceptor, CA_CERT, REGIONAL_CERT, REGIONAL_KEY};
use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
use gcp_stub::api::router;
use gcp_stub::registry::Registry;
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DEFAULT_CONFIG: &str = "config/global.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const MODULE: &str = "gcp-stub";

#[derive(Deserialize)]
struct Seed {
    id: String,
    rcp: String,
    eki: String,
}

#[derive(Deserialize)]
struct Config {
    port: u16,
    tls_dir: String,
    state_file: String,
    #[serde(default)]
    regions: Vec<Seed>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_CONFIG.to_string());
    let cfg: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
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
    let addr = SocketAddr::from((BIND_IP, cfg.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!(
        "gcp-stub listening on {addr} (mutual TLS), {} regions, {} tenants",
        reg.regions().len(),
        reg.tenants().len()
    );
    serve_tls(MODULE, listener, tls, router(reg), HANDSHAKE_TIMEOUT).await;
    Ok(())
}
