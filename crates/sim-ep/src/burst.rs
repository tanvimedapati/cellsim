use crate::agent::Agent;
use crate::fleet::{register, settings_for, Plan};
use crate::link::Link;
use crate::recorder::{self, Recorder, Row};
use crate::store::{self, Saved};
use common::pki::EPM_NAME;
use common::tls;
use proto::error::ErrorCode;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct BurstReport {
    pub tried: usize,
    pub ok: usize,
    pub failed: usize,
    pub first_failure: Option<String>,
    pub row: Option<Row>,
}

pub fn gap(per_s: u32) -> Duration {
    Duration::from_secs_f64(1.0 / f64::from(per_s.max(1)))
}

pub async fn burst(plan: Arc<Plan>, first: usize, count: usize, per_s: u32) -> BurstReport {
    let begin = Instant::now();
    let tasks: Vec<_> = (0..count)
        .map(|i| {
            let plan = plan.clone();
            let at = begin + gap(per_s) * i as u32;
            tokio::spawn(async move {
                tokio::time::sleep_until(at).await;
                let n = first + i;
                let token = plan.tokens.get(n).cloned().unwrap_or_default();
                let started = Instant::now();
                let out = register(&plan, &token).await;
                let took = started.elapsed();
                let saved = out.as_ref().ok().cloned();
                if let Some(s) = &saved {
                    let _ = store::save(&plan.dir, n, s);
                }
                (took, out.map(|_| ()).map_err(|e| format!("{:?}", e.code)))
            })
        })
        .collect();
    let mut rec = Recorder::default();
    let mut ok = 0;
    let mut first_failure = None;
    for t in tasks {
        match t.await {
            Ok((took, Ok(()))) => {
                ok += 1;
                rec.record(recorder::REGISTER, took, true);
            }
            Ok((took, Err(why))) => {
                rec.record(recorder::REGISTER, took, false);
                first_failure.get_or_insert(why);
            }
            Err(e) => {
                first_failure.get_or_insert(e.to_string());
            }
        }
    }
    BurstReport {
        tried: count,
        ok,
        failed: count - ok,
        first_failure,
        row: rec.rows().into_iter().next(),
    }
}

pub async fn refusals(plan: &Plan, tokens: &[String]) -> Vec<Option<ErrorCode>> {
    let mut out = Vec::new();
    for t in tokens {
        out.push(register(plan, t).await.err().map(|e| e.code));
    }
    out
}

async fn works(plan: &Plan, saved: &Saved) -> Result<(), String> {
    let pair = (saved.cert_pem.as_bytes(), saved.key_pem.as_bytes());
    let cfg = tls::client_config(&plan.ca, Some(pair)).map_err(|e| format!("tls: {e}"))?;
    let link = Link::open(plan.addr, cfg, EPM_NAME, plan.step_wait)
        .await
        .map_err(|e| format!("open: {e}"))?;
    let mut agent = Agent::new(settings_for(plan, &saved.ep_id), link);
    agent.hello().await.map_err(|e| format!("hello: {e}"))?;
    agent.auth_once().await.map_err(|e| format!("auth: {e}"))?;
    Ok(())
}

pub async fn sample_works(plan: &Plan, first: usize, count: usize, total: usize) -> usize {
    let step = (total / count.max(1)).max(1);
    let mut good = 0;
    let mut first_failure: Option<String> = None;
    for i in 0..count {
        let n = first + (i * step).min(total.saturating_sub(1));
        match store::load(&plan.dir, n) {
            None => {
                first_failure.get_or_insert(format!("endpoint {n} not saved"));
            }
            Some(saved) => match works(plan, &saved).await {
                Ok(()) => good += 1,
                Err(e) => {
                    first_failure.get_or_insert(format!("endpoint {n}: {e}"));
                }
            },
        }
    }
    if let Some(f) = first_failure {
        println!("sample first failure: {f}");
    }
    good
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paced() {
        assert_eq!(gap(50), Duration::from_millis(20));
        assert_eq!(gap(0), Duration::from_secs(1));
    }
}
