use crate::admin::EndpointStatus;
use crate::error::ErrorCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthRules {
    pub interval_s: u64,
    pub max_failures: u32,
    pub lockout_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyRules {
    pub set_size: u32,
    pub threshold: u32,
    pub ttl_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertRules {
    pub life_s: u64,
    pub renew_fraction: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerRule {
    pub from: String,
    pub to: String,
    pub allow: bool,
    pub idle_s: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub to_tenant: String,
    pub from: String,
    pub to: String,
    pub expires: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub ver: u64,
    pub tenant: String,
    pub issued_at: u64,
    pub auth: AuthRules,
    pub keys: KeyRules,
    pub keepalive_s: u64,
    pub cert: CertRules,
    pub groups: BTreeMap<String, Vec<String>>,
    pub peers: Vec<PeerRule>,
    pub cross_tenant: Vec<Grant>,
    pub offline_max_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedBundle {
    pub ver: u64,
    pub body: String,
    pub sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Hello,
    Auth,
    Keyset,
    Peer,
    Cert,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Obligations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_s: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub allow: bool,
    pub reason: Option<ErrorCode>,
    pub policy_ver: u64,
    pub obligations: Obligations,
}

impl Decision {
    pub fn allow(policy_ver: u64) -> Self {
        Self {
            allow: true,
            reason: None,
            policy_ver,
            obligations: Obligations::default(),
        }
    }

    pub fn deny(reason: ErrorCode, policy_ver: u64) -> Self {
        Self {
            allow: false,
            reason: Some(reason),
            policy_ver,
            obligations: Obligations::default(),
        }
    }

    pub fn with_idle(mut self, idle_s: u64) -> Self {
        self.obligations.idle_s = Some(idle_s);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecideReq {
    pub tenant: String,
    pub ep_id: String,
    pub action: Action,
    pub peer_ep: Option<String>,
    pub peer_tenant: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    pub enrolled: bool,
    pub status: EndpointStatus,
    pub failures: u32,
    pub sets_in_ttl: u32,
    pub old_set_used_up: bool,
    pub csr_matches: bool,
    pub offline_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecideCall {
    pub req: DecideReq,
    pub facts: Facts,
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> PolicyBundle {
        PolicyBundle {
            ver: 42,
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
            groups: BTreeMap::from([(
                "finance".to_string(),
                vec!["ep-a".to_string(), "ep-b".to_string()],
            )]),
            peers: vec![PeerRule {
                from: "finance".into(),
                to: "it".into(),
                allow: true,
                idle_s: Some(1800),
            }],
            cross_tenant: vec![Grant {
                to_tenant: "T2".into(),
                from: "finance".into(),
                to: "payments".into(),
                expires: 9,
            }],
            offline_max_s: 3600,
        }
    }

    #[test]
    fn a_bundle_round_trips() {
        let b = sample();
        let s = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<PolicyBundle>(&s).unwrap(), b);
    }

    #[test]
    fn a_deny_names_its_reason() {
        let d = Decision::deny(ErrorCode::PeerDenied, 3);
        assert!(!d.allow);
        assert_eq!(d.reason, Some(ErrorCode::PeerDenied));
    }

    #[test]
    fn an_allow_can_carry_an_idle_obligation() {
        assert_eq!(
            Decision::allow(3).with_idle(1800).obligations.idle_s,
            Some(1800)
        );
    }

    #[test]
    fn actions_use_snake_case() {
        assert_eq!(
            serde_json::to_string(&Action::Keyset).unwrap(),
            "\"keyset\""
        );
    }
}
