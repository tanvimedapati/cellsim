use crate::config::Settings;
use proto::policy::{AuthRules, CertRules, KeyRules, PolicyBundle};

pub fn from_settings(cfg: &Settings, tenant: &str, ver: u64) -> PolicyBundle {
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
