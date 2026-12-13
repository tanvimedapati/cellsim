use common::client::HttpClient;
use common::config::Settings;
use common::metrics::{self, Meter};
use common::pki::{read, CA_CERT, EPM_NAME};
use common::tls;
use eki_stub::seed;
use eki_stub::source::{KeySource, SeedSource, EP_ROLE};
use proto::ep::{Device, EpReply, RegisterReply, RegisterRequest};
use sim_ep::agent::{Agent, Settings as AgentSettings};
use sim_ep::fleet::{self, Live};
use sim_ep::identity::new_identity;
use sim_ep::link::Link;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);
const REGISTER_PATH: &str = "/v1/register";
const OS: &str = "linux";
const PERCENT_F: f64 = 100.0;
const AGENT_VER: &str = "sim-0.1";
const P50: f64 = 50.0;
const P99: f64 = 99.0;
const USAGE: &str = "usage:\n  sim-ep one <config> <epm_host:port> <token> <rounds> [every_s]\n  sim-ep fleet <config> <epm_host:port> <tokens_file> <count> <seconds> <results_file> [every_s]";
const TICK: Duration = Duration::from_secs(10);
const METRICS_IP: [u8; 4] = [0, 0, 0, 0];
const MODULE: &str = "sim-ep";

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
    match a.first().map(String::as_str) {
        Some("one") => single(&a[1..]).await,
        Some("fleet") => fleet(&a[1..]).await,
        _ => Err(USAGE.into()),
    }
}

async fn fleet(a: &[String]) -> Result<(), Fail> {
    let [config, server, tokens, count, secs, out, rest @ ..] = a else {
        return Err(USAGE.into());
    };
    let every = rest.first().map(|s| s.parse::<u64>()).transpose()?;
    let cfg = Settings::load(Path::new(config))?;
    let addr: SocketAddr = server.to_socket_addrs()?.next().ok_or(USAGE)?;
    let count: usize = count.parse()?;
    let tokens: Vec<String> = std::fs::read_to_string(tokens)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    metrics::install(SocketAddr::from((METRICS_IP, cfg.ports.metrics_sim)))?;
    let plan = Arc::new(fleet::plan_from_config(
        &cfg,
        addr,
        tokens,
        count,
        Duration::from_secs(secs.parse()?),
        every.map(Duration::from_secs),
    )?);
    let live = Arc::new(Live::default());
    let watcher = tokio::spawn(watch(live.clone(), plan.run_for));
    let res = fleet::run(plan, live).await;
    watcher.abort();
    std::fs::write(out, serde_json::to_string_pretty(&res)?)?;
    println!(
        "done: {} endpoints, {} registered, {} reused, {} dead",
        res.endpoints, res.registered, res.reused, res.dead
    );
    println!(
        "policy acks {} rejected {} last ack {:?} ms; suspended {} refused on reconnect {} last suspend {:?} ms",
        res.policy_acks,
        res.policy_rejected,
        res.last_ack_ms,
        res.suspended,
        res.refused_after,
        res.last_suspended_ms
    );
    println!(
        "auth ok {} failed {} error rate {:.4}% out of keys {} keysets {}",
        res.auth_ok,
        res.auth_failed,
        res.error_rate * PERCENT_F,
        res.out_of_keys,
        res.keysets
    );
    for r in &res.rows {
        println!(
            "{:<12} n {:>6} err {:>4} p50 {:>8.1} p95 {:>8.1} p99 {:>8.1} max {:>8.1} ms",
            r.kind, r.count, r.errors, r.p50_ms, r.p95_ms, r.p99_ms, r.max_ms
        );
    }
    for e in &res.dead_sample {
        println!("dead: {e}");
    }
    println!("results in {out}");
    Ok(())
}

async fn watch(live: Arc<Live>, run_for: Duration) {
    let meter = Meter::new(MODULE);
    let began = tokio::time::Instant::now();
    loop {
        let (s, c, d) = (
            live.started.load(Ordering::Relaxed),
            live.connected.load(Ordering::Relaxed),
            live.dead.load(Ordering::Relaxed),
        );
        let (a, p) = (
            live.acked.load(Ordering::Relaxed),
            live.suspended.load(Ordering::Relaxed),
        );
        meter.endpoints("policy_acked", a as f64);
        meter.endpoints("suspended", p as f64);
        meter.endpoints("started", s as f64);
        meter.endpoints("connected", c as f64);
        meter.endpoints("dead", d as f64);
        println!(
            "{:>5}s of {}s: started {s} connected {c} dead {d} acked {a} suspended {p}",
            began.elapsed().as_secs(),
            run_for.as_secs()
        );
        tokio::time::sleep(TICK).await;
    }
}

async fn single(a: &[String]) -> Result<(), Fail> {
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
        policy_pub: fleet::policy_pub(&cfg),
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
