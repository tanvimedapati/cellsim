use crate::admin::{now_ms, Admin};
use crate::audit;
use crate::checks::{self, CheckResult, Registration};
use common::config::Settings;
use common::metrics::Meter;
use proto::policy::PeerRule;
use serde::Serialize;
use sim_ep::burst::{burst, refusals, sample_works};
use sim_ep::fleet::{self, Live};
use sim_ep::peers;
use sim_ep::replay;
use sim_ep::store;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const REPORT_EVERY: Duration = Duration::from_secs(60);
const GAUGE_EVERY: Duration = Duration::from_secs(5);
const METER_MODULE: &str = "sim-ep";
const REG_DIR: &str = "reg";

fn write<T: Serialize>(out: &Path, name: &str, value: &T) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(out.join(name), text).map_err(|e| e.to_string())
}

fn epm(cfg: &Settings) -> SocketAddr {
    SocketAddr::from((cfg.run.epm_host, cfg.ports.epm_https))
}

async fn report(live: Arc<Live>, total: Duration) {
    let meter = Meter::new(METER_MODULE);
    let began = Instant::now();
    let mut last = None;
    loop {
        live.publish(&meter);
        let due = last.is_none_or(|t: Instant| t.elapsed() >= REPORT_EVERY);
        if !due {
            tokio::time::sleep(GAUGE_EVERY).await;
            continue;
        }
        last = Some(Instant::now());
        println!(
            "{:>5}s of {}s: connected {} dead {} acked {} suspended {}",
            began.elapsed().as_secs(),
            total.as_secs(),
            live.connected.load(Ordering::Relaxed),
            live.dead.load(Ordering::Relaxed),
            live.acked.load(Ordering::Relaxed),
            live.suspended.load(Ordering::Relaxed)
        );
        tokio::time::sleep(GAUGE_EVERY).await;
    }
}

pub async fn steady(cfg: &Settings, out: &Path) -> Result<Vec<CheckResult>, String> {
    let ck = &cfg.checks;
    let admin = Admin::connect(cfg)?;
    let fleet_n = cfg.fleet.endpoints as usize;
    let tokens = admin
        .tokens(
            &ck.tenant,
            &ck.group,
            fleet_n + ck.replay_endpoints,
            ck.token_ttl_s,
        )
        .await?;
    let run_for = Duration::from_secs(ck.steady_s);
    let plan = fleet::plan_from_config(cfg, epm(cfg), tokens, fleet_n, run_for, None)
        .map_err(|e| e.to_string())?;
    let plan = Arc::new(plan);
    let live = Arc::new(Live::default());
    let start = Instant::now();
    let fleet_task = tokio::spawn(fleet::run(plan.clone(), live.clone()));
    let printer = tokio::spawn(report(live.clone(), run_for));
    tokio::time::sleep_until(start + Duration::from_secs(ck.policy_at_s)).await;
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in 0..fleet_n {
        let Some(saved) = store::load(&plan.dir, n) else {
            continue;
        };
        let name = if peers::in_main(n) {
            &ck.group
        } else {
            &ck.peer_other_group
        };
        groups.entry(name.clone()).or_default().push(saved.ep_id);
    }
    for k in 0..cfg.remote.endpoints {
        let name = if peers::in_main(k as usize) {
            &ck.group
        } else {
            &ck.peer_other_group
        };
        groups
            .entry(name.clone())
            .or_default()
            .push(common::addr::remote_id(k));
    }
    let peer_rules = vec![PeerRule {
        from: ck.group.clone(),
        to: ck.group.clone(),
        allow: true,
        idle_s: None,
    }];
    let sent = admin.change_peers(&ck.tenant, groups, peer_rules).await?;
    println!("policy version {} sent", sent.ver);
    tokio::time::sleep_until(start + Duration::from_secs(ck.replay_at_s)).await;
    let replays =
        replay::parallel(plan.clone(), fleet_n, ck.replay_endpoints, ck.replay_rounds).await;
    println!("parallel replays: {replays:?}");
    tokio::time::sleep_until(start + Duration::from_secs(ck.suspend_at_s)).await;
    let eps: Vec<String> = (0..ck.suspend_count)
        .filter_map(|n| store::load(&plan.dir, n).map(|s| s.ep_id))
        .collect();
    let suspended_at = admin.suspend(&eps).await?;
    println!("suspended {} endpoints", eps.len());
    let res = fleet_task.await.map_err(|e| e.to_string())?;
    printer.abort();
    let audit = audit::double_use(cfg).await?;
    let t = &cfg.targets;
    let grace = checks::grace_s(cfg);
    let results = vec![
        checks::steady(&res, t),
        checks::single_use(&audit, &replays),
        checks::keyset_cycle(&res, t, ck.keysets_needed),
        checks::policy_push(
            &res,
            sent.at_ms,
            sent.ver,
            fleet_n,
            cfg.policy.ack_target_s + grace,
        ),
        checks::suspend(&res, suspended_at, ck.suspend_count, t.suspend_s + grace),
        checks::peers(&res, t),
        checks::certs(&res),
    ];
    write(out, "fleet.json", &res)?;
    write(out, "replay.json", &replays)?;
    write(out, "audit.json", &audit)?;
    write(out, "checks-steady.json", &results)?;
    Ok(results)
}

pub async fn register(cfg: &Settings, out: &Path) -> Result<CheckResult, String> {
    let ck = &cfg.checks;
    let admin = Admin::connect(cfg)?;
    let valid = admin
        .tokens(&ck.tenant, &ck.group, ck.reg_valid, ck.token_ttl_s)
        .await?;
    let late = admin
        .tokens(&ck.tenant, &ck.group, ck.reg_expired, ck.reg_expired_ttl_s)
        .await?;
    let mut plan = fleet::plan_from_config(
        cfg,
        epm(cfg),
        valid.clone(),
        ck.reg_valid,
        Duration::ZERO,
        None,
    )
    .map_err(|e| e.to_string())?;
    plan.dir = Path::new(&cfg.run.data_dir).join(REG_DIR);
    let plan = Arc::new(plan);
    let began = now_ms();
    let report = burst(plan.clone(), 0, ck.reg_valid, ck.reg_per_s).await;
    println!(
        "registered {} of {} in {} ms",
        report.ok,
        report.tried,
        now_ms() - began
    );
    let reused = refusals(&plan, &valid[..ck.reg_reused.min(valid.len())]).await;
    let expired = refusals(&plan, &late).await;
    let sample_ok = sample_works(&plan, 0, ck.reg_sample, ck.reg_valid).await;
    let result = checks::registration(
        &Registration {
            burst: &report,
            reused: &reused,
            expired: &expired,
            sample_ok,
            sample_n: ck.reg_sample,
        },
        ck,
        &cfg.targets,
    );
    write(out, "register.json", &report)?;
    write(out, "checks-register.json", &result)?;
    Ok(result)
}
