use crate::agent::{Agent, AgentError};
use crate::fleet::{identity, settings_for, Plan};
use crate::link::Link;
use crate::recorder::Recorder;
use common::pki::EPM_NAME;
use common::tls;
use proto::ep::EpReply;
use proto::error::ErrorCode;
use serde::Serialize;
use std::sync::Arc;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ReplayReport {
    pub trials: usize,
    pub one_wins: usize,
    pub both_ok: usize,
    pub none_ok: usize,
    pub wrong_refusal: usize,
    pub failed: usize,
}

pub fn judge(a: &EpReply, b: &EpReply) -> Verdict {
    let win = |r: &EpReply| matches!(r, EpReply::AuthResult { ok: true, .. });
    let right = |r: &EpReply| {
        matches!(
            r,
            EpReply::Error(e) if matches!(e.code, ErrorCode::NonceUnknown | ErrorCode::KeyUsed)
        )
    };
    match (win(a), win(b)) {
        (true, true) => Verdict::BothOk,
        (false, false) => Verdict::NoneOk,
        (true, false) if right(b) => Verdict::OneWins,
        (false, true) if right(a) => Verdict::OneWins,
        _ => Verdict::WrongRefusal,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    OneWins,
    BothOk,
    NoneOk,
    WrongRefusal,
}

async fn endpoint(plan: &Plan, n: usize, rounds: usize) -> Result<Vec<Verdict>, String> {
    let (saved, _) = identity(plan, n, &mut Recorder::default()).await?;
    let pair = (saved.cert_pem.as_bytes(), saved.key_pem.as_bytes());
    let cfg = tls::client_config(&plan.ca, Some(pair)).map_err(|e| format!("{e:?}"))?;
    let open = || Link::open(plan.addr, cfg.clone(), EPM_NAME, plan.step_wait);
    let mut agent = Agent::new(
        settings_for(plan, &saved.ep_id),
        open().await.map_err(|e| e.to_string())?,
    );
    let mut other = open().await.map_err(|e| e.to_string())?;
    agent.hello().await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for _ in 0..rounds {
        let (a, b): (EpReply, EpReply) = agent
            .answer_twice(&mut other)
            .await
            .map_err(|e: AgentError| e.to_string())?;
        out.push(judge(&a, &b));
    }
    Ok(out)
}

pub async fn parallel(plan: Arc<Plan>, first: usize, count: usize, rounds: usize) -> ReplayReport {
    let tasks: Vec<_> = (first..first + count)
        .map(|n| {
            let plan = plan.clone();
            tokio::spawn(async move { endpoint(&plan, n, rounds).await })
        })
        .collect();
    let mut report = ReplayReport::default();
    for t in tasks {
        match t.await {
            Ok(Ok(verdicts)) => {
                for v in verdicts {
                    report.trials += 1;
                    match v {
                        Verdict::OneWins => report.one_wins += 1,
                        Verdict::BothOk => report.both_ok += 1,
                        Verdict::NoneOk => report.none_ok += 1,
                        Verdict::WrongRefusal => report.wrong_refusal += 1,
                    }
                }
            }
            _ => report.failed += 1,
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::error::ErrorReply;

    fn won() -> EpReply {
        EpReply::AuthResult {
            ok: true,
            keys_left: 3,
            next_auth_s: 600,
        }
    }

    fn refused(code: ErrorCode) -> EpReply {
        EpReply::Error(ErrorReply::new(code, "x"))
    }

    #[test]
    fn clean() {
        let nonce = refused(ErrorCode::NonceUnknown);
        assert_eq!(judge(&won(), &nonce), Verdict::OneWins);
        assert_eq!(judge(&nonce, &won()), Verdict::OneWins);
        let used = refused(ErrorCode::KeyUsed);
        assert_eq!(judge(&won(), &used), Verdict::OneWins);
    }

    #[test]
    fn doubled() {
        assert_eq!(judge(&won(), &won()), Verdict::BothOk);
    }

    #[test]
    fn nobody() {
        let a = refused(ErrorCode::NonceUnknown);
        assert_eq!(judge(&a, &a), Verdict::NoneOk);
    }

    #[test]
    fn odd() {
        let odd = refused(ErrorCode::Overloaded);
        assert_eq!(judge(&won(), &odd), Verdict::WrongRefusal);
    }
}
