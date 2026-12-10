use common::config::Settings;
use eki_stub::api::{router, App};
use eki_stub::seed;
use eki_stub::source::SeedSource;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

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
    let seed = seed::load_or_create(Path::new(&cfg.run.data_dir))?;
    let source = SeedSource::new(&seed);
    let app = router(Arc::new(App { source, clock }));
    let addr = SocketAddr::from((BIND_IP, cfg.ports.eki_stub));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("eki-stub listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
