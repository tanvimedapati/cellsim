use common::sign::{public_hex, sign, Seed};
use proto::admin::PolicyChange;
use proto::policy::{PolicyBundle, SignedBundle};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

pub const FIRST_VER: u64 = 1;

pub struct PolicyAuthor {
    seed: Seed,
    template: PolicyBundle,
    bundles: Mutex<HashMap<String, PolicyBundle>>,
}

fn seal(seed: &Seed, bundle: &PolicyBundle) -> SignedBundle {
    let body = serde_json::to_string(bundle).unwrap_or_default();
    SignedBundle {
        ver: bundle.ver,
        sig: sign(seed, &body),
        body,
    }
}

fn apply(bundle: &mut PolicyBundle, change: PolicyChange) {
    if let Some(v) = change.auth {
        bundle.auth = v;
    }
    if let Some(v) = change.keys {
        bundle.keys = v;
    }
    if let Some(v) = change.keepalive_s {
        bundle.keepalive_s = v;
    }
    if let Some(v) = change.cert {
        bundle.cert = v;
    }
    if let Some(v) = change.groups {
        bundle.groups = v;
    }
    if let Some(v) = change.peers {
        bundle.peers = v;
    }
    if let Some(v) = change.cross_tenant {
        bundle.cross_tenant = v;
    }
    if let Some(v) = change.offline_max_s {
        bundle.offline_max_s = v;
    }
}

impl PolicyAuthor {
    pub fn new(seed: Seed, template: PolicyBundle) -> Self {
        Self {
            seed,
            template,
            bundles: Mutex::new(HashMap::new()),
        }
    }

    pub fn public_hex(&self) -> String {
        public_hex(&self.seed)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, PolicyBundle>> {
        self.bundles.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fresh(&self, tenant: &str, now_s: u64) -> PolicyBundle {
        PolicyBundle {
            ver: FIRST_VER,
            tenant: tenant.into(),
            issued_at: now_s,
            ..self.template.clone()
        }
    }

    pub fn current(&self, tenant: &str, now_s: u64) -> SignedBundle {
        let mut all = self.lock();
        let b = all
            .entry(tenant.to_string())
            .or_insert_with(|| self.fresh(tenant, now_s));
        seal(&self.seed, b)
    }

    pub fn change(&self, tenant: &str, change: PolicyChange, now_s: u64) -> SignedBundle {
        let mut all = self.lock();
        let b = all
            .entry(tenant.to_string())
            .or_insert_with(|| self.fresh(tenant, now_s));
        apply(b, change);
        b.ver += 1;
        b.issued_at = now_s;
        seal(&self.seed, b)
    }

    pub fn newer(&self, tenant: &str, have: u64, now_s: u64) -> Option<SignedBundle> {
        let cur = self.current(tenant, now_s);
        (cur.ver > have).then_some(cur)
    }
}

#[cfg(test)]
pub fn sample_template() -> PolicyBundle {
    use proto::policy::{AuthRules, CertRules, KeyRules};
    PolicyBundle {
        ver: 0,
        tenant: String::new(),
        issued_at: 0,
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::sign::verify;
    use proto::policy::AuthRules;

    const SEED: Seed = [9; 32];
    const NOW: u64 = 1_800_000_000;
    const INTERVAL: u64 = 600;
    const FASTER: u64 = 30;

    fn author() -> PolicyAuthor {
        PolicyAuthor::new(SEED, sample_template())
    }

    fn faster() -> PolicyChange {
        PolicyChange {
            auth: Some(AuthRules {
                interval_s: FASTER,
                max_failures: 5,
                lockout_s: 300,
            }),
            ..PolicyChange::default()
        }
    }

    fn open(s: &SignedBundle) -> PolicyBundle {
        serde_json::from_str(&s.body).unwrap()
    }

    #[test]
    fn first() {
        let s = author().current("T1", NOW);
        assert_eq!(s.ver, FIRST_VER);
        let b = open(&s);
        assert_eq!(b.tenant, "T1");
        assert_eq!(b.issued_at, NOW);
        assert_eq!(b.auth.interval_s, INTERVAL);
    }

    #[test]
    fn signed() {
        let a = author();
        let s = a.current("T1", NOW);
        assert!(verify(&a.public_hex(), &s.body, &s.sig));
        assert!(!verify(
            &a.public_hex(),
            &s.body.replace("T1", "T2"),
            &s.sig
        ));
    }

    #[test]
    fn bumped() {
        let a = author();
        let s = a.change("T1", faster(), NOW);
        assert_eq!(s.ver, FIRST_VER + 1);
        assert_eq!(open(&s).auth.interval_s, FASTER);
        assert_eq!(open(&s).keys.set_size, 5);
        assert_eq!(
            a.change("T1", PolicyChange::default(), NOW).ver,
            FIRST_VER + 2
        );
    }

    #[test]
    fn apart() {
        let a = author();
        a.change("T1", faster(), NOW);
        assert_eq!(a.current("T2", NOW).ver, FIRST_VER);
        assert_eq!(open(&a.current("T2", NOW)).auth.interval_s, INTERVAL);
    }

    #[test]
    fn newer() {
        let a = author();
        let v2 = a.change("T1", faster(), NOW).ver;
        assert!(a.newer("T1", v2, NOW).is_none());
        assert_eq!(a.newer("T1", v2 - 1, NOW).unwrap().ver, v2);
    }

    #[test]
    fn steady() {
        let a = author();
        assert_eq!(a.current("T1", NOW), a.current("T1", NOW));
    }
}
