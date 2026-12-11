use proto::policy::PolicyBundle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub trait Bundles {
    fn get(&self, tenant: &str) -> Option<Arc<PolicyBundle>>;
}

#[derive(Default)]
pub struct MemBundles {
    map: Mutex<HashMap<String, Arc<PolicyBundle>>>,
}

impl MemBundles {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, bundle: PolicyBundle) {
        let tenant = bundle.tenant.clone();
        self.map.lock().unwrap().insert(tenant, Arc::new(bundle));
    }
}

impl Bundles for MemBundles {
    fn get(&self, tenant: &str) -> Option<Arc<PolicyBundle>> {
        self.map.lock().unwrap().get(tenant).cloned()
    }
}

pub fn from_settings(cfg: &common::config::Settings, tenant: &str, ver: u64) -> PolicyBundle {
    use proto::policy::{AuthRules, CertRules, KeyRules};
    PolicyBundle {
        ver,
        tenant: tenant.into(),
        issued_at: 0,
        auth: AuthRules {
            interval_s: cfg.auth.interval_s,
            max_failures: cfg.auth.max_failures,
            lockout_s: cfg.auth.lockout_s,
        },
        keys: KeyRules {
            set_size: cfg.keys.set_size,
            threshold: cfg.keys.threshold,
            ttl_s: cfg.keys.ttl_s,
        },
        keepalive_s: cfg.session.keepalive_s,
        cert: CertRules {
            life_s: cfg.cert.life_s,
            renew_fraction: cfg.cert.renew_fraction,
        },
        groups: Default::default(),
        peers: vec![],
        cross_tenant: vec![],
        offline_max_s: cfg.policy.offline_max_s,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use proto::policy::{AuthRules, CertRules, KeyRules};
    use std::collections::BTreeMap;

    pub fn sample(tenant: &str, ver: u64) -> PolicyBundle {
        PolicyBundle {
            ver,
            tenant: tenant.into(),
            issued_at: 1,
            auth: AuthRules {
                interval_s: 600,
                max_failures: 3,
                lockout_s: 60,
            },
            keys: KeyRules {
                set_size: 5,
                threshold: 2,
                ttl_s: 1500,
            },
            keepalive_s: 60,
            cert: CertRules {
                life_s: 3600,
                renew_fraction: 0.8,
            },
            groups: BTreeMap::new(),
            peers: vec![],
            cross_tenant: vec![],
            offline_max_s: 3600,
        }
    }

    #[test]
    fn from_config() {
        let cfg =
            common::config::Settings::parse(include_str!("../../../config/lab-1k.toml"), "lab-1k")
                .unwrap();
        let b = from_settings(&cfg, "T1", 4);
        assert_eq!((b.ver, b.tenant.as_str()), (4, "T1"));
        assert_eq!(b.auth.interval_s, cfg.auth.interval_s);
        assert_eq!(b.keys.set_size, cfg.keys.set_size);
        assert_eq!(b.keepalive_s, cfg.session.keepalive_s);
        assert_eq!(b.offline_max_s, cfg.policy.offline_max_s);
    }

    #[test]
    fn found() {
        let b = MemBundles::new();
        b.put(sample("T1", 3));
        assert_eq!(b.get("T1").unwrap().ver, 3);
    }

    #[test]
    fn missing() {
        assert!(MemBundles::new().get("T9").is_none());
    }

    #[test]
    fn newer() {
        let b = MemBundles::new();
        b.put(sample("T1", 3));
        b.put(sample("T1", 4));
        assert_eq!(b.get("T1").unwrap().ver, 4);
    }
}
