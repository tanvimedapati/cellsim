use proto::policy::{PolicyBundle, SignedBundle};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub trait Bundles {
    fn get(&self, tenant: &str) -> Option<Arc<PolicyBundle>>;

    fn signed(&self, _tenant: &str) -> Option<Arc<SignedBundle>> {
        None
    }
}

impl<T: Bundles> Bundles for Arc<T> {
    fn get(&self, tenant: &str) -> Option<Arc<PolicyBundle>> {
        self.as_ref().get(tenant)
    }

    fn signed(&self, tenant: &str) -> Option<Arc<SignedBundle>> {
        self.as_ref().signed(tenant)
    }
}

#[derive(Default)]
pub struct MemBundles {
    map: Mutex<HashMap<String, Arc<PolicyBundle>>>,
    sealed: Mutex<HashMap<String, Arc<SignedBundle>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    Signature,
    Body,
    Older,
}

impl MemBundles {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, bundle: PolicyBundle) {
        let tenant = bundle.tenant.clone();
        self.map.lock().unwrap().insert(tenant, Arc::new(bundle));
    }

    pub fn get_ver(&self, tenant: &str) -> Option<u64> {
        self.map.lock().unwrap().get(tenant).map(|b| b.ver)
    }

    pub fn put_signed(&self, public_hex: &str, signed: SignedBundle) -> Result<u64, SealError> {
        if !common::sign::verify(public_hex, &signed.body, &signed.sig) {
            return Err(SealError::Signature);
        }
        let bundle: PolicyBundle =
            serde_json::from_str(&signed.body).map_err(|_| SealError::Body)?;
        if bundle.ver != signed.ver {
            return Err(SealError::Body);
        }
        let mut map = self.map.lock().unwrap();
        if map.get(&bundle.tenant).is_some_and(|b| b.ver > bundle.ver) {
            return Err(SealError::Older);
        }
        let (tenant, ver) = (bundle.tenant.clone(), bundle.ver);
        map.insert(tenant.clone(), Arc::new(bundle));
        self.sealed.lock().unwrap().insert(tenant, Arc::new(signed));
        Ok(ver)
    }
}

impl Bundles for MemBundles {
    fn get(&self, tenant: &str) -> Option<Arc<PolicyBundle>> {
        self.map.lock().unwrap().get(tenant).cloned()
    }

    fn signed(&self, tenant: &str) -> Option<Arc<SignedBundle>> {
        self.sealed.lock().unwrap().get(tenant).cloned()
    }
}

pub use common::policy::from_settings;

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
