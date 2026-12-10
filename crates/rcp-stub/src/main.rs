use common::config::Settings;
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
    let ca = TestCa::new(CA_NAME, cfg.cert.life_s)?;
    let reg = Registrar::new(ca, NullControl, POLICY_VER);
    let app = router(Arc::new(App { reg, clock }));
    let addr = SocketAddr::from((BIND_IP, cfg.ports.rcp_stub));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("rcp-stub listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
