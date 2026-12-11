use cgw::{router, Gateway};
use common::client::HttpClient;
use common::config::Settings;
use common::metrics;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const UPSTREAM_WAIT: Duration = Duration::from_secs(10);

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
    let upstream = |port: u16| {
        HttpClient::tls(
            SocketAddr::from((UPSTREAM_IP, port)),
            tls_cfg.clone(),
            REGIONAL_NAME,
            UPSTREAM_WAIT,
        )
    };
    let gateway = Gateway::new(upstream(cfg.ports.rcp_stub)?, upstream(cfg.ports.eki_stub)?);
    metrics::install(SocketAddr::from((BIND_IP, cfg.ports.metrics_cgw)))?;
    let addr = SocketAddr::from((BIND_IP, cfg.ports.cgw_local));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("cgw listening on {addr}");
    axum::serve(listener, router(Arc::new(gateway))).await?;
    Ok(())
}
