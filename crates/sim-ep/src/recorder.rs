use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;

pub const REGISTER: &str = "register";
pub const HELLO: &str = "hello";
pub const PING: &str = "ping";
pub const KEYSET: &str = "keyset.get";
pub const AUTH_START: &str = "auth.start";
pub const AUTH_ANSWER: &str = "auth.answer";
pub const AUTH: &str = "auth";
pub const POLICY_GET: &str = "policy.get";
pub const POLICY_ACK: &str = "policy.ack";
pub const SUSPEND_ACK: &str = "suspend.ack";
pub const PEER: &str = "peer.lookup";
pub const CERT: &str = "cert.renew";

pub const P50: f64 = 50.0;
pub const P95: f64 = 95.0;
pub const P99: f64 = 99.0;
const PERCENT: f64 = 100.0;
const MS_PER_S: f64 = 1000.0;

pub fn percentile(samples: &[Duration], pct: f64) -> Option<Duration> {
    let mut sorted = samples.to_vec();
    sorted.sort();
    let last = sorted.len().checked_sub(1)?;
    let at = ((pct / PERCENT) * last as f64).ceil() as usize;
    sorted.get(at.min(last)).copied()
}

fn ms(d: Option<Duration>) -> f64 {
    d.map_or(0.0, |d| d.as_secs_f64() * MS_PER_S)
}

#[derive(Debug, Clone, Default)]
struct Series {
    took: Vec<Duration>,
    errors: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Recorder {
    series: BTreeMap<&'static str, Series>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub kind: String,
    pub count: u64,
    pub errors: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

impl Recorder {
    pub fn record(&mut self, kind: &'static str, took: Duration, ok: bool) {
        let s = self.series.entry(kind).or_default();
        s.took.push(took);
        if !ok {
            s.errors += 1;
        }
    }

    pub fn merge(&mut self, other: Recorder) {
        for (kind, o) in other.series {
            let s = self.series.entry(kind).or_default();
            s.took.extend(o.took);
            s.errors += o.errors;
        }
    }

    pub fn count(&self, kind: &str) -> u64 {
        self.series.get(kind).map_or(0, |s| s.took.len() as u64)
    }

    pub fn rows(&self) -> Vec<Row> {
        self.series
            .iter()
            .map(|(kind, s)| Row {
                kind: (*kind).to_string(),
                count: s.took.len() as u64,
                errors: s.errors,
                p50_ms: ms(percentile(&s.took, P50)),
                p95_ms: ms(percentile(&s.took, P95)),
                p99_ms: ms(percentile(&s.took, P99)),
                max_ms: ms(s.took.iter().max().copied()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms_of(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn empty() {
        assert!(Recorder::default().rows().is_empty());
        assert_eq!(percentile(&[], P99), None);
    }

    #[test]
    fn rows() {
        let mut r = Recorder::default();
        for n in 1..=100 {
            r.record(AUTH, ms_of(n), n != 7);
        }
        let row = &r.rows()[0];
        assert_eq!(row.count, 100);
        assert_eq!(row.errors, 1);
        assert_eq!(row.p50_ms, 51.0);
        assert_eq!(row.p99_ms, 100.0);
        assert_eq!(row.max_ms, 100.0);
    }

    #[test]
    fn merged() {
        let mut a = Recorder::default();
        let mut b = Recorder::default();
        a.record(PING, ms_of(5), true);
        b.record(PING, ms_of(9), false);
        b.record(HELLO, ms_of(1), true);
        a.merge(b);
        assert_eq!(a.count(PING), 2);
        assert_eq!(a.count(HELLO), 1);
        let ping = a.rows().into_iter().find(|r| r.kind == PING).unwrap();
        assert_eq!(ping.errors, 1);
        assert_eq!(ping.max_ms, 9.0);
    }
}
