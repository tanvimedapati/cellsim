use common::client::HttpClient;
use common::config::Settings;
use common::metrics;
use common::pki::{
    acceptor, read, CA_CERT, CLIENTS_CA, EPM_NAME, POLICY_PUB, POLICY_SEED, REGIONAL_CERT,
    REGIONAL_KEY,
};
use common::policy::from_settings;
use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
use common::{sign, tls};
use proto::regional::CellInfo;
use rcp_stub::api::{router, App};
use rcp_stub::ca::TestCa;
use rcp_stub::cells::{CellRouter, Connect};
use rcp_stub::control::{queue_file, Control, ControlError, ControlSender};
use rcp_stub::peers::Peers;
use rcp_stub::policy::{PolicyAuthor, FIRST_VER};
use rcp_stub::registrar::Registrar;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "config/lab-1k.toml";
const CA_NAME: &str = "1dome lab test ca";
const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const POLICY_VER: u64 = 0;
const MODULE: &str = "rcp-stub";
const CONTROL_WAIT: Duration = Duration::from_secs(5);
const CONTROL_RETRY: Duration = Duration::from_secs(1);
const MS_PER_S: u64 = 1000;
const POLICY_TEMPLATE_TENANT: &str = "";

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
    let ca = TestCa::load_or_create(dir, CA_NAME, cfg.cert.life_s)?;
    std::fs::write(dir.join(CLIENTS_CA), ca.ca_pem())?;
    metrics::install(SocketAddr::from((BIND_IP, cfg.ports.metrics_rcp)))?;
    let seed = sign::load_or_create(&dir.join(POLICY_SEED))?;
    let mut author =
        PolicyAuthor::new(seed, from_settings(&cfg, POLICY_TEMPLATE_TENANT, FIRST_VER));
    if cfg.run.region_id.is_some() {
        author = author.keep_in(Path::new(&cfg.run.data_dir))?;
    }
    std::fs::write(dir.join(POLICY_PUB), author.public_hex())?;
    let ca_pem = read(dir, CA_CERT)?;
    let pair = (read(dir, REGIONAL_CERT)?, read(dir, REGIONAL_KEY)?);
    let to_cell = tls::client_config(&ca_pem, Some((&pair.0, &pair.1)))?;
    let keep_dir = cfg
        .run
        .region_id
        .as_ref()
        .map(|_| std::path::PathBuf::from(&cfg.run.data_dir));
    let connect: Connect = Box::new(move |at| {
        let addr: SocketAddr = at.parse().map_err(|_| ControlError::Address)?;
        let client = HttpClient::tls(addr, to_cell.clone(), EPM_NAME, CONTROL_WAIT)
            .map_err(|_| ControlError::Address)?;
        let keep = keep_dir.as_ref().map(|d| queue_file(d, at));
        let sender = ControlSender::start(client, CONTROL_RETRY, clock() * MS_PER_S, keep);
        Ok(Box::new(sender) as Box<dyn Control>)
    });
    let cells = if cfg.run.region_id.is_some() {
        CellRouter::strict(connect, Path::new(&cfg.run.data_dir))?
            .silent_after(Duration::from_secs(cfg.run.cell_silent_s))
    } else {
        CellRouter::new(connect)
    };
    let own = cfg.run.region_id.is_none().then(|| CellInfo {
        cell: cfg.run.cell_id.clone(),
        tenants: Vec::new(),
        control: cfg.control_addr().to_string(),
    });
    if let Some(own) = &own {
        cells.join(own)?;
    }
    let mut reg = Registrar::new(ca, cells, POLICY_VER);
    if cfg.run.region_id.is_some() {
        reg = reg.keep_in(Path::new(&cfg.run.data_dir))?;
    }
    let app = router(Arc::new(App {
        reg,
        author,
        clock,
        peers: Peers::new(
            cfg.remote.tenant.clone(),
            cfg.remote.cell_id.clone(),
            cfg.remote.endpoints,
        ),
    }));
    let addr = SocketAddr::from((BIND_IP, cfg.ports.rcp_stub));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("rcp-stub listening on {addr} (mutual TLS)");
    serve_tls(MODULE, listener, tls, app, HANDSHAKE_TIMEOUT).await;
    Ok(())
}
