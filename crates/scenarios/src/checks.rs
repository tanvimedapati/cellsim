use crate::audit::DoubleUse;
use common::config::{Checks, Settings, Targets};
use proto::error::ErrorCode;
use serde::Serialize;
use sim_ep::burst::BurstReport;
use sim_ep::fleet::Results;
use sim_ep::replay::ReplayReport;

const PERCENT: f64 = 100.0;
const MS_PER_S: f64 = 1000.0;
const AUTH: &str = "auth";
const KEYSET: &str = "keyset.get";
const PEER: &str = "peer.lookup";

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub id: u8,
    pub name: &'static str,
    pub pass: bool,
    pub numbers: Vec<(String, String)>,
}

impl CheckResult {
    fn new(id: u8, name: &'static str) -> Self {
        Self {
            id,
            name,
            pass: true,
            numbers: Vec::new(),
        }
    }

    fn note(&mut self, label: &str, value: impl ToString) {
        self.numbers.push((label.into(), value.to_string()));
    }

    fn need(&mut self, label: &str, value: impl ToString, ok: bool) {
        self.note(label, value);
        self.pass &= ok;
    }

    pub fn line(&self) -> String {
        let verdict = if self.pass { "PASS" } else { "FAIL" };
        let numbers: Vec<String> = self
            .numbers
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect();
        format!(
            "check {} {}: {verdict}  {}",
            self.id,
            self.name,
            numbers.join(", ")
        )
    }
}

fn p99_ms(res: &Results, kind: &str) -> Option<f64> {
    res.rows.iter().find(|r| r.kind == kind).map(|r| r.p99_ms)
}

pub fn steady(res: &Results, t: &Targets) -> CheckResult {
    let mut c = CheckResult::new(1, "steady authentication");
    let p99 = p99_ms(res, AUTH);
    c.need(
        "p99 ms",
        format!("{:.1} (limit {})", p99.unwrap_or(f64::NAN), t.auth_p99_ms),
        p99.is_some_and(|p| p < t.auth_p99_ms as f64),
    );
    c.need(
        "error rate %",
        format!(
            "{:.4} (limit {})",
            res.error_rate * PERCENT,
            t.error_rate * PERCENT
        ),
        res.error_rate < t.error_rate,
    );
    c.note("logins", res.auth_ok + res.auth_failed);
    c.need("endpoints dead", res.dead, res.dead == 0);
    c
}

pub fn single_use(audit: &DoubleUse, replay: &ReplayReport) -> CheckResult {
    let mut c = CheckResult::new(2, "single use");
    c.need("keys used twice", audit.used_twice, audit.used_twice == 0);
    c.need(
        "keys consumed vs logins audited",
        format!("{} vs {}", audit.consumed, audit.ok_rows),
        audit.consumed == audit.ok_rows,
    );
    c.need(
        "parallel replays refused",
        format!("{} of {}", replay.one_wins, replay.trials),
        replay.trials > 0 && replay.one_wins == replay.trials,
    );
    c.need("both answers accepted", replay.both_ok, replay.both_ok == 0);
    c.need(
        "wrong refusal or none accepted",
        replay.wrong_refusal + replay.none_ok,
        replay.wrong_refusal + replay.none_ok == 0,
    );
    c.need("replay endpoints failed", replay.failed, replay.failed == 0);
    c
}

pub fn keyset_cycle(res: &Results, t: &Targets, need: u64) -> CheckResult {
    let mut c = CheckResult::new(3, "key-set cycle");
    let p99 = p99_ms(res, KEYSET);
    c.need(
        "keyset p99 ms",
        format!("{:.1} (limit {})", p99.unwrap_or(f64::NAN), t.keyset_p99_ms),
        p99.is_some_and(|p| p < t.keyset_p99_ms as f64),
    );
    c.need(
        "fewest key sets on one endpoint",
        format!("{} (need {need})", res.keysets_min),
        res.keysets_min >= need,
    );
    c.need("out of keys", res.out_of_keys, res.out_of_keys == 0);
    c
}

pub fn grace_s(cfg: &Settings) -> u64 {
    if cfg.session.pull() {
        cfg.auth.interval_s
    } else {
        0
    }
}

pub fn policy_push(
    res: &Results,
    sent_ms: u64,
    ver: u64,
    expect: usize,
    limit_s: u64,
) -> CheckResult {
    let mut c = CheckResult::new(4, "policy push");
    c.note("version", ver);
    c.need(
        "acks",
        format!("{} (need {expect})", res.policy_acks),
        res.policy_acks >= expect as u64,
    );
    let took = res
        .last_ack_ms
        .map(|at| at.saturating_sub(sent_ms) as f64 / MS_PER_S);
    c.need(
        "last ack after s",
        format!(
            "{} (limit {limit_s})",
            took.map_or("none".into(), |s| format!("{s:.2}"))
        ),
        took.is_some_and(|s| s < limit_s as f64),
    );
    c.need(
        "bundles rejected",
        res.policy_rejected,
        res.policy_rejected == 0,
    );
    c
}

pub fn suspend(res: &Results, sent_ms: u64, count: usize, limit_s: u64) -> CheckResult {
    let mut c = CheckResult::new(5, "suspend");
    c.need(
        "disconnected",
        format!("{} (need {count})", res.suspended),
        res.suspended == count,
    );
    let took = res
        .last_suspended_ms
        .map(|at| at.saturating_sub(sent_ms) as f64 / MS_PER_S);
    c.need(
        "last disconnect after s",
        format!(
            "{} (limit {limit_s})",
            took.map_or("none".into(), |s| format!("{s:.2}"))
        ),
        took.is_some_and(|s| s < limit_s as f64),
    );
    c.need(
        "refused on reconnect",
        format!("{} (need {count})", res.refused_after),
        res.refused_after == count,
    );
    c
}

pub fn peers(res: &Results, t: &Targets) -> CheckResult {
    let mut c = CheckResult::new(6, "peer lookup");
    c.need(
        "lookups",
        format!("{} (need {})", res.peer_lookups, res.endpoints),
        res.peer_lookups >= res.endpoints as u64,
    );
    c.need("wrong answers", res.peer_wrong, res.peer_wrong == 0);
    c.need(
        "allowed pairs answered ok",
        res.peer_allowed_ok,
        res.peer_allowed_ok > 0,
    );
    c.need(
        "denied pairs refused",
        res.peer_denied_ok,
        res.peer_denied_ok > 0,
    );
    c.need(
        "cross-cell lookups",
        format!("{} of {}", res.peer_cross, res.peer_lookups),
        res.peer_cross > 0,
    );
    c.need(
        "cross-cell allowed answered ok",
        res.peer_cross_allowed_ok,
        res.peer_cross_allowed_ok > 0,
    );
    c.need(
        "cross-cell denied refused",
        res.peer_cross_denied_ok,
        res.peer_cross_denied_ok > 0,
    );
    c.note("lookups skipped", res.peer_skipped);
    let p99 = p99_ms(res, PEER);
    c.need(
        "lookup p99 ms",
        format!("{:.1} (limit {})", p99.unwrap_or(f64::NAN), t.peer_p99_ms),
        p99.is_some_and(|p| p < t.peer_p99_ms as f64),
    );
    c
}

pub fn certs(res: &Results) -> CheckResult {
    let mut c = CheckResult::new(7, "certificate renewal");
    c.need("renewals due in the run", res.cert_due, res.cert_due > 0);
    c.need(
        "renewed",
        format!("{} of {}", res.renewed, res.cert_due),
        res.renewed == res.cert_due,
    );
    c.need(
        "renewed before expiry",
        format!("{} of {}", res.renewed_in_time, res.renewed),
        res.renewed_in_time == res.renewed,
    );
    c.need("renewals failed", res.renew_failed, res.renew_failed == 0);
    c.need(
        "open past old expiry",
        format!("{} of {}", res.survived_expiry, res.expired_in_run),
        res.survived_expiry == res.expired_in_run,
    );
    c.need("endpoints dead", res.dead, res.dead == 0);
    c
}

pub struct Registration<'a> {
    pub burst: &'a BurstReport,
    pub reused: &'a [Option<ErrorCode>],
    pub expired: &'a [Option<ErrorCode>],
    pub sample_ok: usize,
    pub sample_n: usize,
}

fn all_refused(got: &[Option<ErrorCode>], code: ErrorCode) -> usize {
    got.iter().filter(|g| **g == Some(code)).count()
}

pub fn registration(r: &Registration, checks: &Checks, t: &Targets) -> CheckResult {
    let mut c = CheckResult::new(11, "registration");
    c.need(
        "valid tokens registered",
        format!("{} of {}", r.burst.ok, checks.reg_valid),
        r.burst.ok == checks.reg_valid,
    );
    let p99 = r.burst.row.as_ref().map(|row| row.p99_ms);
    c.need(
        "register p99 ms",
        format!(
            "{:.1} (limit {})",
            p99.unwrap_or(f64::NAN),
            t.register_p99_ms
        ),
        p99.is_some_and(|p| p < t.register_p99_ms as f64),
    );
    let used = all_refused(r.reused, ErrorCode::TokenUsed);
    c.need(
        "used tokens refused",
        format!("{used} of {}", r.reused.len()),
        used == r.reused.len() && used == checks.reg_reused,
    );
    let late = all_refused(r.expired, ErrorCode::TokenExpired);
    c.need(
        "expired tokens refused",
        format!("{late} of {}", r.expired.len()),
        late == r.expired.len() && late == checks.reg_expired,
    );
    c.need(
        "sampled endpoints working",
        format!("{} of {}", r.sample_ok, r.sample_n),
        r.sample_n > 0 && r.sample_ok == r.sample_n,
    );
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use sim_ep::recorder::Row;

    const LAB: &str = include_str!("../../../config/lab-1k.toml");
    const SENT: u64 = 1_000_000;

    fn settings() -> common::config::Settings {
        common::config::Settings::parse(LAB, "lab-1k").unwrap()
    }

    fn row(kind: &str, p99: f64) -> Row {
        Row {
            kind: kind.into(),
            count: 10,
            errors: 0,
            p50_ms: 1.0,
            p95_ms: 2.0,
            p99_ms: p99,
            max_ms: p99,
        }
    }

    fn good() -> Results {
        Results {
            endpoints: 1000,
            registered: 1000,
            reused: 0,
            dead: 0,
            dead_sample: vec![],
            auth_ok: 3000,
            auth_failed: 0,
            error_rate: 0.0,
            out_of_keys: 0,
            keysets: 3000,
            keysets_min: 3,
            policy_acks: 1000,
            policy_rejected: 0,
            last_ack_ms: Some(SENT + 700),
            suspended: 100,
            refused_after: 100,
            last_suspended_ms: Some(SENT + 800),
            peer_lookups: 1000,
            peer_allowed_ok: 250,
            peer_denied_ok: 750,
            peer_wrong: 0,
            peer_skipped: 0,
            peer_cross: 100,
            peer_cross_allowed_ok: 25,
            peer_cross_denied_ok: 75,
            cert_due: 1000,
            renewed: 1000,
            renewed_in_time: 1000,
            renew_failed: 0,
            expired_in_run: 1000,
            survived_expiry: 1000,
            rows: vec![
                row("auth", 60.0),
                row("keyset.get", 40.0),
                row("peer.lookup", 30.0),
            ],
        }
    }

    fn audit(twice: i64) -> DoubleUse {
        DoubleUse {
            consumed: 50,
            ok_rows: 50,
            used_twice: twice,
        }
    }

    fn replay() -> ReplayReport {
        ReplayReport {
            trials: 100,
            one_wins: 100,
            ..ReplayReport::default()
        }
    }

    #[test]
    fn steady_pass() {
        assert!(steady(&good(), &settings().targets).pass);
    }

    #[test]
    fn steady_slow() {
        let mut r = good();
        r.rows = vec![row("auth", 800.0)];
        assert!(!steady(&r, &settings().targets).pass);
    }

    #[test]
    fn steady_errors() {
        let mut r = good();
        r.error_rate = 0.002;
        assert!(!steady(&r, &settings().targets).pass);
    }

    #[test]
    fn steady_no_row() {
        let mut r = good();
        r.rows.clear();
        assert!(!steady(&r, &settings().targets).pass);
    }

    #[test]
    fn single_pass() {
        assert!(single_use(&audit(0), &replay()).pass);
    }

    #[test]
    fn single_twice() {
        assert!(!single_use(&audit(1), &replay()).pass);
    }

    #[test]
    fn single_replay_fail() {
        let mut r = replay();
        r.both_ok = 1;
        r.one_wins = 99;
        assert!(!single_use(&audit(0), &r).pass);
        assert!(!single_use(&audit(0), &ReplayReport::default()).pass);
    }

    #[test]
    fn single_mismatch() {
        let mut a = audit(0);
        a.ok_rows = 49;
        assert!(!single_use(&a, &replay()).pass);
    }

    #[test]
    fn keysets_pass() {
        assert!(keyset_cycle(&good(), &settings().targets, 3).pass);
    }

    #[test]
    fn keysets_short() {
        let mut r = good();
        r.keysets_min = 2;
        assert!(!keyset_cycle(&r, &settings().targets, 3).pass);
        let mut r = good();
        r.out_of_keys = 1;
        assert!(!keyset_cycle(&r, &settings().targets, 3).pass);
    }

    #[test]
    fn policy_pass() {
        assert!(policy_push(&good(), SENT, 2, 1000, 60).pass);
    }

    #[test]
    fn policy_late() {
        let mut r = good();
        r.last_ack_ms = Some(SENT + 61_000);
        assert!(!policy_push(&r, SENT, 2, 1000, 60).pass);
        let mut r = good();
        r.policy_acks = 999;
        assert!(!policy_push(&r, SENT, 2, 1000, 60).pass);
        let mut r = good();
        r.last_ack_ms = None;
        assert!(!policy_push(&r, SENT, 2, 1000, 60).pass);
    }

    #[test]
    fn suspend_pass() {
        assert!(suspend(&good(), SENT, 100, 60).pass);
    }

    #[test]
    fn suspend_fail() {
        let mut r = good();
        r.refused_after = 99;
        assert!(!suspend(&r, SENT, 100, 60).pass);
        let mut r = good();
        r.suspended = 99;
        assert!(!suspend(&r, SENT, 100, 60).pass);
        let mut r = good();
        r.last_suspended_ms = Some(SENT + 90_000);
        assert!(!suspend(&r, SENT, 100, 60).pass);
    }

    fn burst(ok: usize, p99: f64) -> BurstReport {
        BurstReport {
            tried: 10_000,
            ok,
            failed: 10_000 - ok,
            first_failure: None,
            row: Some(row("register", p99)),
        }
    }

    fn registered(b: &BurstReport, used: usize, late: usize, sample: usize) -> CheckResult {
        let cfg = settings();
        let reused = vec![Some(ErrorCode::TokenUsed); used];
        let expired = vec![Some(ErrorCode::TokenExpired); late];
        let r = Registration {
            burst: b,
            reused: &reused,
            expired: &expired,
            sample_ok: sample,
            sample_n: 100,
        };
        registration(&r, &cfg.checks, &cfg.targets)
    }

    #[test]
    fn registration_pass() {
        assert!(registered(&burst(10_000, 80.0), 100, 100, 100).pass);
    }

    #[test]
    fn registration_fail() {
        assert!(!registered(&burst(9_999, 80.0), 100, 100, 100).pass);
        assert!(!registered(&burst(10_000, 3000.0), 100, 100, 100).pass);
        assert!(!registered(&burst(10_000, 80.0), 99, 100, 100).pass);
        assert!(!registered(&burst(10_000, 80.0), 100, 99, 100).pass);
        assert!(!registered(&burst(10_000, 80.0), 100, 100, 99).pass);
    }

    #[test]
    fn wrong_code() {
        let cfg = settings();
        let b = burst(10_000, 80.0);
        let reused = vec![Some(ErrorCode::TokenInvalid); 100];
        let expired = vec![Some(ErrorCode::TokenExpired); 100];
        let r = Registration {
            burst: &b,
            reused: &reused,
            expired: &expired,
            sample_ok: 100,
            sample_n: 100,
        };
        assert!(!registration(&r, &cfg.checks, &cfg.targets).pass);
    }

    #[test]
    fn printed() {
        let line = steady(&good(), &settings().targets).line();
        assert!(line.starts_with("check 1 steady authentication: PASS"));
        assert!(line.contains("p99 ms"));
    }

    #[test]
    fn peers_pass() {
        assert!(peers(&good(), &settings().targets).pass);
    }

    #[test]
    fn peers_wrong() {
        let mut r = good();
        r.peer_wrong = 1;
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn peers_few() {
        let mut r = good();
        r.peer_lookups = 999;
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn peers_one_sided() {
        let mut r = good();
        r.peer_denied_ok = 0;
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn peers_slow() {
        let mut r = good();
        r.rows.retain(|x| x.kind != "peer.lookup");
        r.rows.push(row("peer.lookup", 900.0));
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn certs_pass() {
        assert!(certs(&good()).pass);
    }

    #[test]
    fn certs_none_due() {
        let mut r = good();
        r.cert_due = 0;
        r.renewed = 0;
        r.renewed_in_time = 0;
        assert!(!certs(&r).pass);
    }

    #[test]
    fn certs_missed() {
        let mut r = good();
        r.renewed = 999;
        r.renewed_in_time = 999;
        assert!(!certs(&r).pass);
    }

    #[test]
    fn certs_late() {
        let mut r = good();
        r.renewed_in_time = 999;
        assert!(!certs(&r).pass);
    }

    #[test]
    fn certs_dropped() {
        let mut r = good();
        r.survived_expiry = 990;
        assert!(!certs(&r).pass);
    }

    #[test]
    fn peers_no_cross() {
        let mut r = good();
        r.peer_cross = 0;
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn peers_cross_one_sided() {
        let mut r = good();
        r.peer_cross_allowed_ok = 0;
        assert!(!peers(&r, &settings().targets).pass);
    }

    #[test]
    fn push_has_no_grace() {
        let cfg = settings();
        assert!(!cfg.session.pull());
        assert_eq!(grace_s(&cfg), 0);
    }

    #[test]
    fn pull_waits_one_interval() {
        let mut cfg = settings();
        cfg.session.mode = common::config::PULL_MODE.to_string();
        assert!(cfg.session.pull());
        assert_eq!(grace_s(&cfg), cfg.auth.interval_s);
    }
}
