pub const GW_REGISTER: &str = "/gw/v1/register";
pub const GW_KEYSETS: &str = "/gw/v1/keysets";
pub const GW_PEERS: &str = "/gw/v1/peers";
pub const RCP_PEERS: &str = "/rcp/v1/peers/lookup";
pub const RCP_REGISTER: &str = "/rcp/v1/register";
pub const EKI_KEYSETS: &str = "/eki/v1/keysets";
pub const RCP_POLICY: &str = "/rcp/v1/policy";
pub const CELL_CONTROL: &str = "/cell/v1/control";
pub const BUNDLE_KEY_PREFIX: &str = "bundle:";
pub const POLICY_CHANNEL_PREFIX: &str = "policy:";
pub const CONTROL_CHANNEL: &str = "ctl";
pub const GW_CERTS: &str = "/gw/v1/certs";
pub const RCP_CERTS_SIGN: &str = "/rcp/v1/certs/sign";
pub const RCP_CELLS: &str = "/rcp/v1/cells";
pub const RCP_TENANTS: &str = "/rcp/v1/tenants";
pub const RCP_CREDENTIALS: &str = "/rcp/v1/credentials";
pub const RCP_ENROLMENTS: &str = "/rcp/v1/enrolments";

use crate::ep::Device;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialReq {
    pub tenant: String,
    pub group: String,
    pub ttl_s: u64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialReply {
    pub token: String,
    pub expires_at_s: u64,
    pub cell: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrolmentState {
    Pending,
    Enrolled,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrolmentView {
    pub label: String,
    pub state: EnrolmentState,
    pub tenant: String,
    pub group: String,
    pub expires_at_s: Option<u64>,
    pub ep_id: Option<String>,
    pub cell: Option<String>,
    pub serial: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantAssign {
    pub cell: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantRow {
    pub tenant: String,
    pub cell: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantList {
    pub tenants: Vec<TenantRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterReq {
    pub cell: String,
    pub token: String,
    pub csr: String,
    pub device: Device,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeregisterReq {
    pub cell: String,
    pub ep_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeysetReq {
    pub cell: String,
    pub tenant: String,
    pub ep_id: String,
    pub count: u32,
    pub ttl_s: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeysetReply {
    pub set_id: String,
    pub ttl_s: u64,
    pub generated_at: String,
    pub expires_at: String,
    pub keys_wrapped_cell: String,
    pub keys_wrapped_ep: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertSignReq {
    pub cell: String,
    pub ep_id: String,
    pub csr: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertSignReply {
    pub cert: String,
    pub not_after: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerQuery {
    pub addr: String,
    pub from_tenant: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerReply {
    pub ep_id: String,
    pub tenant: String,
    pub cell: String,
    pub allow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    EndpointAdded,
    EndpointRemoved,
    PolicyChanged,
    Suspend,
    Resume,
    RevokeKeyset,
    IssueKeyset,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellInfo {
    pub cell: String,
    #[serde(default)]
    pub tenants: Vec<String>,
    pub control: String,
}

impl CellInfo {
    pub fn serves(&self, tenant: &str) -> bool {
        self.tenants.is_empty() || self.tenants.iter().any(|t| t == tenant)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellList {
    pub cells: Vec<CellInfo>,
    #[serde(default)]
    pub silent: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlMsg {
    pub seq: u64,
    pub kind: ControlKind,
    pub tenant: String,
    pub ep_id: Option<String>,
    pub ver: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyNotice {
    pub ver: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlEvent {
    pub kind: ControlKind,
    pub tenant: String,
    pub ep_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlAck {
    pub ack: u64,
    pub applied_at: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Telemetry {
    pub cell: String,
    pub window: u64,
    pub counters: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertReq {
    pub ep_id: String,
    pub csr: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertReply {
    pub cert: String,
    pub not_after: u64,
    pub serial: String,
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_kinds_use_snake_case() {
        assert_eq!(
            serde_json::to_string(&ControlKind::EndpointAdded).unwrap(),
            "\"endpoint_added\""
        );
        assert_eq!(
            serde_json::to_string(&ControlKind::RevokeKeyset).unwrap(),
            "\"revoke_keyset\""
        );
    }

    #[test]
    fn a_control_message_round_trips() {
        let m = ControlMsg {
            seq: 7,
            kind: ControlKind::PolicyChanged,
            tenant: "T1".into(),
            ep_id: None,
            ver: Some(42),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<ControlMsg>(&s).unwrap(), m);
    }

    #[test]
    fn a_keyset_request_carries_its_count() {
        let r = KeysetReq {
            cell: "c".into(),
            tenant: "t".into(),
            ep_id: "e".into(),
            count: 5,
            ttl_s: 30,
        };
        assert_eq!(serde_json::to_value(&r).unwrap()["count"], 5);
    }
}

pub const CPOL_DECIDE: &str = "/v1/decide";
pub const CPOL_BUNDLE: &str = "/v1/bundle";
pub const CPOL_CHANGED: &str = "/v1/changed";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChangedNotice {
    pub tenant: String,
    pub ver: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerReq {
    pub addr: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub ep_id: String,
    pub tenant: String,
    pub cell: String,
}
