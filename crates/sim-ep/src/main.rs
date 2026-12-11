use common::client::HttpClient;
use common::config::Settings;
use common::pki::{read, CA_CERT, EPM_NAME};
use common::tls;
use eki_stub::seed;
use eki_stub::source::{KeySource, SeedSource, EP_ROLE};
use proto::ep::{Device, EpReply, RegisterReply, RegisterRequest};
use sim_ep::agent::{Agent, Settings as AgentSettings};
use sim_ep::identity::new_identity;
use sim_ep::link::Link;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);
const REGISTER_PATH: &str = "/v1/register";
const OS: &str = "linux";
const AGENT_VER: &str = "sim-0.1";
const P50: f64 = 50.0;
const P99: f64 = 99.0;
const USAGE: &str = "usage: sim-ep <config> <epm_host:port> <token> <rounds> [every_s]";

type Fail = Box<dyn std::error::Error>;

fn ms(d: Option<Duration>) -> String {
    d.map_or("-".into(), |d| {
        format!("{:.1} ms", d.as_secs_f64() * 1000.0)
    })
}

fn code(r: Result<EpReply, sim_ep::agent::AgentError>) -> String {
    match r {
        Ok(EpReply::Error(e)) => format!("{:?}", e.code),
        Ok(other) => format!("unexpected {other:?}"),
        Err(e) => e.to_string(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Fail> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (Some(config), Some(server), Some(token), Some(rounds)) =
        (a.first(), a.get(1), a.get(2), a.get(3))
    else {
        return Err(USAGE.into());
    };
    let every = a.get(4).map(|s| s.parse::<u64>()).transpose()?;
    let cfg = Settings::load(Path::new(config))?;
    let addr: SocketAddr = server.to_socket_addrs()?.next().ok_or(USAGE)?;
    let dir = Path::new(&cfg.tls.dir);
    let ca = read(dir, CA_CERT)?;
    let identity = new_identity()?;
    let anon = HttpClient::tls(addr, tls::client_config(&ca, None)?, EPM_NAME, WAIT)?;
    let req = RegisterRequest {
        token: token.clone(),
        csr: identity.csr_pem.clone(),
        device: Device {
            os: OS.into(),
            agent_ver: AGENT_VER.into(),
            host: "sim-ep".into(),
        },
    };
    let reg: RegisterReply = anon
        .call(REGISTER_PATH, &req)
        .await
        .map_err(|f| format!("register: {:?}", f.into_reply()))?;
    println!("registered as {} (tenant {})", reg.ep_id, reg.tenant);
    let pair = (reg.client_cert.as_bytes(), identity.key_pem.as_bytes());
    let link_cfg = tls::client_config(&ca, Some(pair))?;
    let link = Link::open(addr, link_cfg, EPM_NAME, WAIT).await?;
    let seed = seed::load_or_create(Path::new(&cfg.run.data_dir))?;
    let settings = AgentSettings {
        ep_id: reg.ep_id.clone(),
        kek: SeedSource::new(&seed).kek(EP_ROLE, &reg.ep_id),
        threshold: cfg.keys.threshold,
        step_wait: WAIT,
        auth_every: every.map(Duration::from_secs),
    };
    let mut agent = Agent::new(settings, link);
    agent
        .run_with(rounds.parse()?, |s| {
            println!(
                "round {} ok, {} failed, last {}",
                s.ok,
                s.failed,
                ms(s.took.last().copied())
            );
        })
        .await?;
    let s = agent.stats.clone();
    println!(
        "done: ok {} failed {} keysets {} pings {} p50 {} p99 {}",
        s.ok,
        s.failed,
        s.keysets,
        s.pings,
        ms(s.percentile(P50)),
        ms(s.percentile(P99))
    );
    if let Some(e) = &s.last_error {
        println!("last error: {e}");
    }
    println!("replay of last answer: {}", code(agent.resend_last().await));
    println!("reuse of first key: {}", code(agent.reuse_first().await));
    Ok(())
}
