use common::sign::verify;
use proto::policy::PolicyBundle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

static PARSED: OnceLock<Mutex<HashMap<String, Arc<PolicyBundle>>>> = OnceLock::new();

fn shared(sig: &str, body: &str) -> Result<Arc<PolicyBundle>, PolicyError> {
    let mut seen = PARSED.get_or_init(Default::default).lock().unwrap();
    if let Some(b) = seen.get(sig) {
        return Ok(b.clone());
    }
    let b: PolicyBundle = serde_json::from_str(body).map_err(|_| PolicyError::Body)?;
    let b = Arc::new(b);
    seen.insert(sig.to_string(), b.clone());
    Ok(b)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    Signature,
    Body,
    Stale,
}

pub struct LocalPolicy {
    public_hex: String,
    ver: u64,
    bundle: Option<Arc<PolicyBundle>>,
}

impl LocalPolicy {
    pub fn new(public_hex: impl Into<String>) -> Self {
        Self {
            public_hex: public_hex.into(),
            ver: 0,
            bundle: None,
        }
    }

    pub fn ver(&self) -> u64 {
        self.ver
    }

    pub fn bundle(&self) -> Option<&PolicyBundle> {
        self.bundle.as_deref()
    }

    pub fn apply(&mut self, ver: u64, body: &str, sig: &str) -> Result<(), PolicyError> {
        if !verify(&self.public_hex, body, sig) {
            return Err(PolicyError::Signature);
        }
        let bundle = shared(sig, body)?;
        if bundle.ver != ver {
            return Err(PolicyError::Body);
        }
        if ver <= self.ver {
            return Err(PolicyError::Stale);
        }
        self.ver = ver;
        self.bundle = Some(bundle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::sign::{public_hex, sign, Seed};
    use proto::policy::{AuthRules, CertRules, KeyRules};

    const SEED: Seed = [8; 32];
    const OTHER: Seed = [9; 32];

    fn bundle(ver: u64) -> String {
        let b = PolicyBundle {
            ver,
            tenant: "T1".into(),
            issued_at: 1,
            auth: AuthRules {
                interval_s: 600,
                max_failures: 5,
                lockout_s: 300,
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
            groups: Default::default(),
            peers: vec![],
            cross_tenant: vec![],
            offline_max_s: 3600,
        };
        serde_json::to_string(&b).unwrap()
    }

    fn local() -> LocalPolicy {
        LocalPolicy::new(public_hex(&SEED))
    }

    #[test]
    fn applies() {
        let mut p = local();
        let body = bundle(2);
        assert_eq!(p.apply(2, &body, &sign(&SEED, &body)), Ok(()));
        assert_eq!(p.ver(), 2);
        assert_eq!(p.bundle().unwrap().ver, 2);
    }

    #[test]
    fn one_copy() {
        let (mut a, mut b) = (local(), local());
        let body = bundle(2);
        let sig = sign(&SEED, &body);
        assert_eq!(a.apply(2, &body, &sig), Ok(()));
        assert_eq!(b.apply(2, &body, &sig), Ok(()));
        assert!(std::ptr::eq(a.bundle().unwrap(), b.bundle().unwrap()));
    }

    #[test]
    fn forged() {
        let mut p = local();
        let body = bundle(2);
        assert_eq!(
            p.apply(2, &body, &sign(&OTHER, &body)),
            Err(PolicyError::Signature)
        );
        assert_eq!(p.ver(), 0);
        assert!(p.bundle().is_none());
    }

    #[test]
    fn edited() {
        let mut p = local();
        let body = bundle(2);
        let sig = sign(&SEED, &body);
        let edited = body.replace("600", "6");
        assert_eq!(p.apply(2, &edited, &sig), Err(PolicyError::Signature));
    }

    #[test]
    fn mislabeled() {
        let mut p = local();
        let body = bundle(2);
        assert_eq!(
            p.apply(3, &body, &sign(&SEED, &body)),
            Err(PolicyError::Body)
        );
    }

    #[test]
    fn junk() {
        let mut p = local();
        let body = "not json";
        assert_eq!(p.apply(1, body, &sign(&SEED, body)), Err(PolicyError::Body));
    }

    #[test]
    fn older() {
        let mut p = local();
        let (v3, v2) = (bundle(3), bundle(2));
        p.apply(3, &v3, &sign(&SEED, &v3)).unwrap();
        assert_eq!(p.apply(2, &v2, &sign(&SEED, &v2)), Err(PolicyError::Stale));
        assert_eq!(p.apply(3, &v3, &sign(&SEED, &v3)), Err(PolicyError::Stale));
        assert_eq!(p.ver(), 3);
    }

    #[test]
    fn no_key() {
        let mut p = LocalPolicy::new("");
        let body = bundle(2);
        assert_eq!(
            p.apply(2, &body, &sign(&SEED, &body)),
            Err(PolicyError::Signature)
        );
    }
}
