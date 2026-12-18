use cgw::bus::RedisBus;
use cgw::control::{router as control_router, Receiver};
use cgw::join::keep_joined;
use cgw::{router, Gateway};
use common::client::HttpClient;
use common::config::Settings;
use common::metrics;
use common::pki::{acceptor, read, CA_CERT, CELL_CERT, CELL_KEY, EPM_CERT, EPM_KEY, REGIONAL_NAME};
use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
use common::tls;
use proto::regional::CellInfo;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const UPSTREAM_WAIT: Duration = Duration::from_secs(10);
const REDIS_HOST: &str = "127.0.0.1";
const CONTROL_MODULE: &str = "cgw-control";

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
    let upstream =
        |addr: SocketAddr| HttpClient::tls(addr, tls_cfg.clone(), REGIONAL_NAME, UPSTREAM_WAIT);
    let gateway = Gateway::new(upstream(cfg.rcp_addr())?, upstream(cfg.eki_addr())?);
    if let Some(link) = &cfg.region {
        let info = CellInfo {
            cell: cfg.run.cell_id.clone(),
            tenants: link.tenants.clone(),
            control: cfg.control_addr().to_string(),
        };
        let every = Duration::from_secs(link.rejoin_s);
        tokio::spawn(keep_joined(upstream(cfg.rcp_addr())?, info, every));
    }
    let bus = RedisBus::connect(REDIS_HOST, cfg.db.redis_port)
        .await
        .map_err(|e| e.0)?;
    let cpol = HttpClient::plain(
        SocketAddr::from((UPSTREAM_IP, cfg.ports.cpol)),
        UPSTREAM_WAIT,
    );
    let receiver = Receiver::new(cpol, bus, clock);
    let tls_in = acceptor(dir, CA_CERT, EPM_CERT, EPM_KEY, true)?;
    let control_addr = SocketAddr::from((BIND_IP, cfg.ports.cell_control));
    let control_listener = tokio::net::TcpListener::bind(control_addr).await?;
    println!("cgw control listening on {control_addr} (mutual TLS)");
    tokio::spawn(serve_tls(
        CONTROL_MODULE,
        control_listener,
        tls_in,
        control_router(Arc::new(receiver)),
        HANDSHAKE_TIMEOUT,
    ));
    metrics::install(SocketAddr::from((BIND_IP, cfg.ports.metrics_cgw)))?;
    let addr = SocketAddr::from((BIND_IP, cfg.ports.cgw_local));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("cgw listening on {addr}");
    axum::serve(listener, router(Arc::new(gateway))).await?;
    Ok(())
}
