use common::config::Settings;
use common::metrics;
use common::pki::{acceptor, CA_CERT, CLIENTS_CA, REGIONAL_CERT, REGIONAL_KEY};
use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
use rcp_stub::api::{router, App};
use rcp_stub::ca::TestCa;
use rcp_stub::control::NullControl;
use rcp_stub::registrar::Registrar;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const CA_NAME: &str = "1dome lab test ca";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const POLICY_VER: u64 = 0;
const MODULE: &str = "rcp-stub";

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
    let tls = acceptor(dir, CA_CERT, REGIONAL_CERT, REGIONAL_KEY, true)?;
    let ca = TestCa::new(CA_NAME, cfg.cert.life_s)?;
    std::fs::write(dir.join(CLIENTS_CA), ca.ca_pem())?;
    metrics::install(SocketAddr::from((BIND_IP, cfg.ports.metrics_rcp)))?;
    let reg = Registrar::new(ca, NullControl, POLICY_VER);
    let app = router(Arc::new(App { reg, clock }));
    let addr = SocketAddr::from((BIND_IP, cfg.ports.rcp_stub));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("rcp-stub listening on {addr} (mutual TLS)");
    serve_tls(MODULE, listener, tls, app, HANDSHAKE_TIMEOUT).await;
    Ok(())
}
