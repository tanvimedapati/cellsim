use common::client::HttpClient;
use common::config::Settings;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use ctl::certs;
use proto::admin::{TokenReply, TokenReq};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(5);
const TOKENS_PATH: &str = "/rcp/v1/tokens";
const USAGE: &str =
    "usage:\n  ctl certs <config>\n  ctl token <config> <tenant> <group> <count> <ttl_s>";

type Fail = Box<dyn std::error::Error>;

fn tls_dir(cfg: &Settings) -> PathBuf {
    PathBuf::from(&cfg.tls.dir)
}

async fn tokens(cfg: &Settings, rest: &[String]) -> Result<(), Fail> {
    let [tenant, group, count, ttl] = rest else {
        return Err(USAGE.into());
    };
    let dir = tls_dir(cfg);
    let ca = read(&dir, CA_CERT)?;
    let (cert, key) = (read(&dir, CELL_CERT)?, read(&dir, CELL_KEY)?);
    let tls_cfg = tls::client_config(&ca, Some((&cert, &key)))?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.ports.rcp_stub));
    let http = HttpClient::tls(addr, tls_cfg, REGIONAL_NAME, WAIT)?;
    let req = TokenReq {
        tenant: tenant.clone(),
        group: group.clone(),
        count: count.parse()?,
        ttl_s: ttl.parse()?,
    };
    let reply: TokenReply = http
        .call(TOKENS_PATH, &req)
        .await
        .map_err(|f| format!("{:?}", f.into_reply()))?;
    for t in reply.tokens {
        println!("{t}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Fail> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(config)) = (args.first(), args.get(1)) else {
        return Err(USAGE.into());
    };
    let cfg = Settings::load(Path::new(config))?;
    match cmd.as_str() {
        "certs" => {
            let made = certs::generate(&tls_dir(&cfg), &cfg.run.cell_id)?;
            println!("wrote {} files in {}", made.len(), cfg.tls.dir);
            Ok(())
        }
        "token" => tokens(&cfg, &args[2..]).await,
        _ => Err(USAGE.into()),
    }
}
