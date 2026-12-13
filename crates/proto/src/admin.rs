use crate::policy::{AuthRules, CertRules, Grant, KeyRules, PeerRule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyChange {
    pub auth: Option<AuthRules>,
    pub keys: Option<KeyRules>,
    pub keepalive_s: Option<u64>,
    pub cert: Option<CertRules>,
    pub groups: Option<BTreeMap<String, Vec<String>>>,
    pub peers: Option<Vec<PeerRule>>,
    pub cross_tenant: Option<Vec<Grant>>,
    pub offline_max_s: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantReq {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantReply {
    pub tenant: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenReq {
    pub tenant: String,
    pub group: String,
    pub count: u32,
    pub ttl_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenReply {
    pub tokens: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointStatus {
    Active,
    Suspended,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointView {
    pub ep_id: String,
    pub tenant: String,
    pub cell: String,
    pub status: EndpointStatus,
    pub policy_ver_acked: u64,
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyAcks {
    pub tenant: String,
    pub ver: u64,
    pub connected: u64,
    pub acked: u64,
    pub last_ack_after_s: Option<f64>,
    pub by_cell: BTreeMap<String, u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_uses_snake_case() {
        assert_eq!(
            serde_json::to_string(&EndpointStatus::Suspended).unwrap(),
            "\"suspended\""
        );
    }

    #[test]
    fn a_token_request_round_trips() {
        let r = TokenReq {
            tenant: "T1".into(),
            group: "finance".into(),
            count: 1000,
            ttl_s: 3600,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<TokenReq>(&s).unwrap(), r);
    }
}
