use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Run {
    pub cell_id: String,
    pub data_dir: String,
    pub epm_host: IpAddr,
    pub epm_instances: u8,
    #[serde(default)]
    pub region_id: Option<String>,
    #[serde(default = "cell_silent_s")]
    pub cell_silent_s: u64,
}

const CELL_SILENT_S: u64 = 30;

fn cell_silent_s() -> u64 {
    CELL_SILENT_S
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegionLink {
    pub config: String,
    #[serde(default)]
    pub tenants: Vec<String>,
    #[serde(default = "rejoin_s")]
    pub rejoin_s: u64,
}

const REJOIN_S: u64 = 10;

fn rejoin_s() -> u64 {
    REJOIN_S
}

#[derive(Debug, Clone, Deserialize)]
pub struct Ports {
    pub epm_https: u16,
    pub cgw_local: u16,
    pub cpol: u16,
    pub rcp_stub: u16,
    pub eki_stub: u16,
    pub cell_control: u16,
    pub metrics_epm: u16,
    pub metrics_cgw: u16,
    pub metrics_cpol: u16,
    pub metrics_rcp: u16,
    pub metrics_eki: u16,
    pub metrics_sim: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Db {
    pub pg_port: u16,
    pub redis_port: u16,
    #[serde(default = "resync_s")]
    pub bundle_resync_s: u64,
    pub cell_db: String,
    pub rcp_db: String,
    pub pg_user: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Tls {
    pub dir: String,
    pub client_cert_days: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Auth {
    pub interval_s: u64,
    pub max_failures: u32,
    pub lockout_s: u64,
    pub nonce_ttl_s: u64,
    pub nonce_bytes: usize,
    #[serde(default)]
    pub slots: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Keys {
    pub set_size: u32,
    pub threshold: u32,
    pub ttl_s: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Session {
    pub keepalive_s: u64,
    pub missed_keepalives: u32,
    #[serde(default = "push_mode")]
    pub mode: String,
}

const RESYNC_S: u64 = 5;

fn resync_s() -> u64 {
    RESYNC_S
}

pub const PUSH_MODE: &str = "push";
pub const PULL_MODE: &str = "pull";

fn push_mode() -> String {
    PUSH_MODE.to_string()
}

impl Session {
    pub fn pull(&self) -> bool {
        self.mode == PULL_MODE
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Cert {
    pub life_s: u64,
    pub renew_fraction: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub ack_target_s: u64,
    pub offline_max_s: u64,
    pub cpol_fallback_s: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Remote {
    pub cell_id: String,
    pub endpoints: u32,
    pub tenant: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Fleet {
    pub endpoints: u32,
    pub ramp_per_s: u32,
    pub start_delay_max_s: u64,
}
const ADMIT_WORKERS: usize = 8;
const ADMIT_QUEUE_LEN: usize = 256;
const ADMIT_WAIT_MS: u64 = 2000;
const ADMIT_RETRY_MIN_S: u64 = 1;
const ADMIT_RETRY_MAX_S: u64 = 5;
const RETRY_TRIES: u32 = 5;
const RETRY_BASE_MS: u64 = 500;
const RETRY_CAP_S: u64 = 30;
const RETRY_JITTER_PCT: u32 = 50;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Admit {
    pub enabled: bool,
    pub workers: usize,
    pub queue_len: usize,
    pub max_wait_ms: u64,
    pub retry_min_s: u64,
    pub retry_max_s: u64,
}

impl Default for Admit {
    fn default() -> Self {
        Self {
            enabled: false,
            workers: ADMIT_WORKERS,
            queue_len: ADMIT_QUEUE_LEN,
            max_wait_ms: ADMIT_WAIT_MS,
            retry_min_s: ADMIT_RETRY_MIN_S,
            retry_max_s: ADMIT_RETRY_MAX_S,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Retry {
    pub tries: u32,
    pub base_ms: u64,
    pub cap_s: u64,
    pub jitter_pct: u32,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            tries: RETRY_TRIES,
            base_ms: RETRY_BASE_MS,
            cap_s: RETRY_CAP_S,
            jitter_pct: RETRY_JITTER_PCT,
        }
    }
}
#[derive(Debug, Clone, Deserialize)]
pub struct Targets {
    pub auth_p99_ms: u64,
    pub error_rate: f64,
    pub keyset_p99_ms: u64,
    pub register_p99_ms: u64,
    pub suspend_s: u64,
    pub peer_p99_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Checks {
    pub steady_s: u64,
    pub policy_at_s: u64,
    pub suspend_at_s: u64,
    pub suspend_count: usize,
    pub keysets_needed: u64,
    pub replay_endpoints: usize,
    pub replay_rounds: usize,
    pub replay_at_s: u64,
    pub peer_at_s: u64,
    pub peer_spread_s: u64,
    pub peer_every_s: u64,
    pub peer_other_group: String,
    pub peer_cross_share: f64,
    pub reg_valid: usize,
    pub reg_per_s: u32,
    pub reg_reused: usize,
    pub reg_expired: usize,
    pub reg_expired_ttl_s: u64,
    pub reg_sample: usize,
    pub token_ttl_s: u64,
    pub tenant: String,
    pub group: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub run: Run,
    pub ports: Ports,
    pub db: Db,
    pub tls: Tls,
    pub auth: Auth,
    pub keys: Keys,
    pub session: Session,
    pub cert: Cert,
    pub policy: Policy,
    pub fleet: Fleet,
    #[serde(default)]
    pub retry: Retry,
    #[serde(default)]
    pub admit: Admit,
    pub targets: Targets,
    pub checks: Checks,
    pub remote: Remote,
    #[serde(default)]
    pub region: Option<RegionLink>,
    #[serde(skip)]
    pub home: Option<Box<Settings>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(String, std::io::Error),
    #[error("bad settings in {0}: {1}")]
    Parse(String, toml::de::Error),
    #[error("bad settings in {0}: {1}")]
    Expand(String, String),
}

impl Settings {
    pub fn rcp_addr(&self) -> SocketAddr {
        let at = self.home.as_deref().unwrap_or(self);
        SocketAddr::from((Ipv4Addr::LOCALHOST, at.ports.rcp_stub))
    }

    pub fn eki_addr(&self) -> SocketAddr {
        let at = self.home.as_deref().unwrap_or(self);
        SocketAddr::from((Ipv4Addr::LOCALHOST, at.ports.eki_stub))
    }

    pub fn control_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.ports.cell_control))
    }

    pub fn parse(text: &str, name: &str) -> Result<Self, ConfigError> {
        let text =
            crate::expand::env_in(text).map_err(|e| ConfigError::Expand(name.to_string(), e))?;
        toml::from_str(&text).map_err(|e| ConfigError::Parse(name.to_string(), e))
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let name = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(name.clone(), e))?;
        let mut cfg = Self::parse(&text, &name)?;
        if let Some(link) = &cfg.region {
            cfg.home = Some(Box::new(Self::load(Path::new(&link.config))?));
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");

    #[test]
    fn lab_1k_parses() {
        let s = Settings::parse(LAB_1K, "lab-1k").unwrap();
        assert_eq!(s.fleet.endpoints, 1000);
        assert_eq!(s.keys.set_size, 5);
    }

    #[test]
    fn own_region_by_default() {
        let s = Settings::parse(LAB_1K, "lab-1k").unwrap();
        assert_eq!(s.rcp_addr().port(), s.ports.rcp_stub);
        assert_eq!(s.eki_addr().port(), s.ports.eki_stub);
        assert!(s.run.region_id.is_none());
    }

    #[test]
    fn linked_region() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let home = root.join("config/regions/region-a.toml");
        let text = format!(
            "{LAB_1K}\n[region]\nconfig = {:?}\ntenants = [\"t1\"]\n",
            home.display().to_string()
        );
        let path = std::env::temp_dir().join(format!("linked-{}.toml", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let s = Settings::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let region = Settings::load(&home).unwrap();
        assert_eq!(s.rcp_addr().port(), region.ports.rcp_stub);
        assert_eq!(s.eki_addr().port(), region.ports.eki_stub);
        assert_ne!(s.rcp_addr().port(), s.ports.rcp_stub);
        let r = s.region.unwrap();
        assert_eq!(r.tenants, vec!["t1".to_string()]);
        assert_eq!(r.rejoin_s, REJOIN_S);
        assert_eq!(region.run.region_id.as_deref(), Some("region-a"));
    }

    #[test]
    fn missing_setting_is_an_error() {
        let cut = LAB_1K.replace("interval_s = 600\n", "");
        assert!(Settings::parse(&cut, "cut").is_err());
    }

    #[test]
    fn ports_are_all_different() {
        let s = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let p = &s.ports;
        let mut all = vec![
            p.epm_https,
            p.cgw_local,
            p.cpol,
            p.rcp_stub,
            p.eki_stub,
            p.cell_control,
            p.metrics_epm,
            p.metrics_cgw,
            p.metrics_cpol,
            p.metrics_rcp,
            p.metrics_eki,
            p.metrics_sim,
            s.db.pg_port,
            s.db.redis_port,
        ];
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 14);
    }

    #[test]
    fn threshold_is_below_set_size() {
        let s = Settings::parse(LAB_1K, "lab-1k").unwrap();
        assert!(s.keys.threshold < s.keys.set_size);
    }
}
