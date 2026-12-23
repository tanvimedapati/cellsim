use metrics::{counter, gauge, histogram};
use std::net::SocketAddr;
use std::time::Duration;

pub const REQUESTS_TOTAL: &str = "onedome_requests_total";
pub const REQUEST_SECONDS: &str = "onedome_request_seconds";
pub const OPEN_CONNECTIONS: &str = "onedome_open_connections";
pub const KAUTH_CONSUMED: &str = "onedome_kauth_consumed_total";
pub const KAUTH_REUSE_REFUSED: &str = "onedome_kauth_reuse_refused_total";
pub const SIM_ENDPOINTS: &str = "onedome_sim_endpoints";
pub const KEY_SETS_HELD: &str = "onedome_key_sets_held";
pub const POLICY_ACK_SECONDS: &str = "onedome_policy_ack_seconds";
pub const ADMIT_WAITING: &str = "onedome_admit_waiting";
pub const ADMIT_IN_FLIGHT: &str = "onedome_admit_in_flight";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Reply,
    Fwd,
    FwdReply,
}

impl Dir {
    pub fn label(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Reply => "reply",
            Dir::Fwd => "fwd",
            Dir::FwdReply => "fwd_reply",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Meter {
    module: &'static str,
}

impl Meter {
    pub fn new(module: &'static str) -> Self {
        Self { module }
    }

    pub fn request(&self, kind: &'static str, dir: Dir, result: &'static str) {
        counter!(REQUESTS_TOTAL, "module" => self.module, "type" => kind, "dir" => dir.label(), "result" => result).increment(1);
    }

    pub fn timed(&self, kind: &'static str, took: Duration) {
        histogram!(REQUEST_SECONDS, "module" => self.module, "type" => kind)
            .record(took.as_secs_f64());
    }

    pub fn connections(&self, open: f64) {
        gauge!(OPEN_CONNECTIONS, "module" => self.module).set(open);
    }

    pub fn endpoints(&self, state: &'static str, n: f64) {
        gauge!(SIM_ENDPOINTS, "module" => self.module, "state" => state).set(n);
    }

    pub fn admission(&self, waiting: f64, in_flight: f64) {
        gauge!(ADMIT_WAITING, "module" => self.module).set(waiting);
        gauge!(ADMIT_IN_FLIGHT, "module" => self.module).set(in_flight);
    }

    pub fn key_sets(&self, n: f64) {
        gauge!(KEY_SETS_HELD, "module" => self.module).set(n);
    }

    pub fn kauth_consumed(&self) {
        counter!(KAUTH_CONSUMED, "module" => self.module).increment(1);
    }

    pub fn kauth_reuse_refused(&self) {
        counter!(KAUTH_REUSE_REFUSED, "module" => self.module).increment(1);
    }

    pub fn policy_ack(&self, took: Duration) {
        histogram!(POLICY_ACK_SECONDS, "module" => self.module).record(took.as_secs_f64());
    }
}

pub const OK: &str = "ok";
pub const ERROR: &str = "error";
pub const REFUSED: &str = "refused";
pub const DUPLICATE: &str = "duplicate";

pub fn result_of(ok: bool) -> &'static str {
    if ok {
        OK
    } else {
        ERROR
    }
}

pub mod testing {
    use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
    use std::sync::OnceLock;

    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

    pub fn handle() -> &'static PrometheusHandle {
        HANDLE.get_or_init(|| {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            let _ = metrics::set_global_recorder(recorder);
            handle
        })
    }

    pub fn total(labels: &[(&str, &str)]) -> u64 {
        handle()
            .render()
            .lines()
            .filter(|l| l.starts_with(super::REQUESTS_TOTAL))
            .filter(|l| {
                labels
                    .iter()
                    .all(|(k, v)| l.contains(&format!("{k}=\"{v}\"")))
            })
            .filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
            .sum()
    }
}

pub fn install(addr: SocketAddr) -> Result<(), String> {
    metrics_exporter_prometheus::PrometheusBuilder::new()
        .with_http_listener(addr)
        .install()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_directions_have_distinct_labels() {
        let mut l = vec![
            Dir::In.label(),
            Dir::Reply.label(),
            Dir::Fwd.label(),
            Dir::FwdReply.label(),
        ];
        l.sort();
        l.dedup();
        assert_eq!(l.len(), 4);
    }

    #[test]
    fn metric_names_start_with_the_prefix() {
        for n in [
            REQUESTS_TOTAL,
            REQUEST_SECONDS,
            OPEN_CONNECTIONS,
            KAUTH_CONSUMED,
            KEY_SETS_HELD,
            KAUTH_REUSE_REFUSED,
            POLICY_ACK_SECONDS,
            ADMIT_WAITING,
            ADMIT_IN_FLIGHT,
        ] {
            assert!(n.starts_with("onedome_"));
        }
    }

    #[test]
    fn recording_without_an_exporter_does_not_panic() {
        let m = Meter::new("test");
        m.request("hello", Dir::In, "ok");
        m.timed("hello", Duration::from_millis(1));
        m.connections(1.0);
    }
}
