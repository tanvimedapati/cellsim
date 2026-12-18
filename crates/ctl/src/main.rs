use common::client::HttpClient;
use common::config::Settings;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use ctl::cell::{lines_of, Cell};
use ctl::certs;
use ctl::region::Region;
use proto::admin::{PolicyChange, TokenReply, TokenReq};
use proto::policy::{AuthRules, SignedBundle};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WAIT: Duration = Duration::from_secs(5);
const TOKENS_PATH: &str = "/rcp/v1/tokens";
const POLICY_PATH: &str = "/rcp/v1/policy";
const ENDPOINTS_PATH: &str = "/rcp/v1/endpoints";
const MODE_DOWN: &str = "down";
const MODE_RESUME: &str = "resume";
const MODE_RESUME_COLD: &str = "resume-cold";
const USAGE: &str =
    "usage:\n  ctl certs <config>\n  ctl token <config> <tenant> <group> <count> <ttl_s>\n  ctl policy <config> <tenant> <auth_interval_s>\n  ctl assign <config> <tenant>...\n  ctl suspend|resume <config> <ep_id>...\n  ctl run <config> steady|register|all <out_dir>\n  ctl cell <config> <out_dir> serve|resume|resume-cold|down|steady|register|all\n  ctl region <config> <out_dir> serve";

type Fail = Box<dyn std::error::Error>;

fn tls_dir(cfg: &Settings) -> PathBuf {
    PathBuf::from(&cfg.tls.dir)
}

fn regional(cfg: &Settings) -> Result<HttpClient, Fail> {
    let dir = tls_dir(cfg);
    let ca = read(&dir, CA_CERT)?;
    let (cert, key) = (read(&dir, CELL_CERT)?, read(&dir, CELL_KEY)?);
    let tls_cfg = tls::client_config(&ca, Some((&cert, &key)))?;
    let addr = cfg.rcp_addr();
    Ok(HttpClient::tls(addr, tls_cfg, REGIONAL_NAME, WAIT)?)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

async fn tokens(cfg: &Settings, rest: &[String]) -> Result<(), Fail> {
    let [tenant, group, count, ttl] = rest else {
        return Err(USAGE.into());
    };
    let http = regional(cfg)?;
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

async fn assign(cfg: &Settings, rest: &[String]) -> Result<(), Fail> {
    if rest.is_empty() {
        return Err(USAGE.into());
    }
    let admin = scenarios::admin::Admin::connect(cfg)?;
    for tenant in rest {
        admin.assign(tenant).await?;
        println!("{tenant} assigned to {}", cfg.run.cell_id);
    }
    Ok(())
}

async fn policy(cfg: &Settings, rest: &[String]) -> Result<(), Fail> {
    let [tenant, interval] = rest else {
        return Err(USAGE.into());
    };
    let change = PolicyChange {
        auth: Some(AuthRules {
            interval_s: interval.parse()?,
            max_failures: cfg.auth.max_failures,
            lockout_s: cfg.auth.lockout_s,
        }),
        ..PolicyChange::default()
    };
    let http = regional(cfg)?;
    let sent = now_ms();
    let raw = http
        .put(
            &format!("{POLICY_PATH}/{tenant}"),
            serde_json::to_vec(&change)?,
        )
        .await?;
    let done = now_ms();
    if raw.status != 200 {
        return Err(format!("policy change answered {}", raw.status).into());
    }
    let signed: SignedBundle = serde_json::from_slice(&raw.body)?;
    println!(
        "policy {} version {} sent at {sent} ms, answered at {done} ms",
        tenant, signed.ver
    );
    Ok(())
}

async fn checks(
    cfg: &Settings,
    what: &str,
    out: &Path,
) -> Result<Vec<scenarios::checks::CheckResult>, Fail> {
    common::metrics::install(SocketAddr::from(([0, 0, 0, 0], cfg.ports.metrics_sim)))?;
    let mut results = Vec::new();
    if what == "steady" || what == "all" {
        results.extend(scenarios::run::steady(cfg, out).await?);
    }
    if what == "register" || what == "all" {
        results.push(scenarios::run::register(cfg, out).await?);
    }
    if results.is_empty() {
        return Err(USAGE.into());
    }
    Ok(results)
}

fn verdict(results: &[scenarios::checks::CheckResult]) -> Result<(), Fail> {
    for r in results {
        println!("{}", r.line());
    }
    if results.iter().all(|r| r.pass) {
        println!("all {} checks passed", results.len());
        Ok(())
    } else {
        let failed = results.iter().filter(|r| !r.pass).count();
        Err(format!("{failed} of {} checks failed", results.len()).into())
    }
}

async fn run(cfg: &Settings, rest: &[String]) -> Result<(), Fail> {
    let [what, out] = rest else {
        return Err(USAGE.into());
    };
    verdict(&checks(cfg, what, Path::new(out)).await?)
}

async fn stop_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

async fn cell(cfg: Settings, config: &Path, rest: &[String]) -> Result<(), Fail> {
    let [out, what] = rest else {
        return Err(USAGE.into());
    };
    let out = Path::new(out);
    let mut cell = Cell::new(cfg.clone(), config, out)?;
    cell.stop_old();
    if what == MODE_DOWN {
        println!("cell processes stopped, its data is kept");
        return Ok(());
    }
    let keeps = what == MODE_RESUME || what == MODE_RESUME_COLD;
    if what == MODE_RESUME_COLD {
        cell.flush_cache().await?;
    }
    if !keeps {
        cell.rotate()?;
        cell.clear().await?;
    }
    cell.start()?;
    println!("cell is up, results go to {}", out.display());
    let serving = keeps || what == "serve";
    let results = if serving {
        cell.watch(stop_signal()).await;
        Ok(Vec::new())
    } else {
        tokio::select! {
            r = checks(&cfg, what, out) => r,
            () = cell.watch(std::future::pending()) => unreachable!(),
        }
    };
    cell.metrics().await;
    cell.stop();
    let (lines, status) = match &results {
        Ok(r) => (lines_of(r), i32::from(!r.iter().all(|c| c.pass))),
        Err(e) => (vec![e.to_string()], 1),
    };
    cell.finish(&lines, status)?;
    let results = results?;
    if !serving {
        verdict(&results)?;
    }
    Ok(())
}

async fn region(cfg: Settings, config: &Path, rest: &[String]) -> Result<(), Fail> {
    let [out, what] = rest else {
        return Err(USAGE.into());
    };
    if what != "serve" {
        return Err(USAGE.into());
    }
    let mut region = Region::new(cfg, config, Path::new(out))?;
    region.stop_old();
    region.certs()?;
    region.start()?;
    println!("region {} is up, logs go to {out}", region.id());
    let died = region.watch(stop_signal()).await;
    region.stop();
    match died {
        Some(name) => Err(format!("{name} stopped").into()),
        None => Ok(()),
    }
}

async fn status(cfg: &Settings, action: &str, eps: &[String]) -> Result<(), Fail> {
    if eps.is_empty() {
        return Err(USAGE.into());
    }
    let http = regional(cfg)?;
    let sent = now_ms();
    let mut done = 0;
    for ep in eps {
        let raw = http
            .post(&format!("{ENDPOINTS_PATH}/{ep}/{action}"), Vec::new())
            .await?;
        if raw.status == 200 {
            done += 1;
        } else {
            println!("{ep}: answered {}", raw.status);
        }
    }
    println!(
        "{action} {done} of {} endpoints, sent at {sent} ms, answered at {} ms",
        eps.len(),
        now_ms()
    );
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
            let made = match &cfg.home {
                Some(home) => {
                    certs::generate_under(&tls_dir(&cfg), &cfg.run.cell_id, &tls_dir(home))?
                }
                None => certs::generate(&tls_dir(&cfg), &cfg.run.cell_id)?,
            };
            println!("wrote {} files in {}", made.len(), cfg.tls.dir);
            Ok(())
        }
        "token" => tokens(&cfg, &args[2..]).await,
        "assign" => assign(&cfg, &args[2..]).await,
        "policy" => policy(&cfg, &args[2..]).await,
        "run" => run(&cfg, &args[2..]).await,
        "cell" => cell(cfg, Path::new(config), &args[2..]).await,
        "region" => region(cfg, Path::new(config), &args[2..]).await,
        "suspend" | "resume" => status(&cfg, cmd, &args[2..]).await,
        _ => Err(USAGE.into()),
    }
}
