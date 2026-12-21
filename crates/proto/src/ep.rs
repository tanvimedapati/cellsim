use crate::error::ErrorReply;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeysetReason {
    First,
    Threshold,
    Expired,
    Lost,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "b")]
pub enum EpRequest {
    #[serde(rename = "hello")]
    Hello {
        agent_ver: String,
        policy_ver: u64,
        set_id: Option<String>,
        keys_left: u32,
    },
    #[serde(rename = "auth.start")]
    AuthStart,
    #[serde(rename = "auth.answer")]
    AuthAnswer {
        nonce: String,
        set_id: String,
        idx: u32,
        mac: String,
    },
    #[serde(rename = "keyset.get")]
    KeysetGet { reason: KeysetReason },
    #[serde(rename = "ping")]
    Ping { tunnels: u32, policy_ver: u64 },
    #[serde(rename = "policy.get")]
    PolicyGet {
        have_ver: u64,
        #[serde(default)]
        gz: bool,
    },
    #[serde(rename = "policy.ack")]
    PolicyAck { ver: u64 },
    #[serde(rename = "suspend.ack")]
    SuspendAck,
    #[serde(rename = "cert.renew")]
    CertRenew { csr: String },
    #[serde(rename = "peer.lookup")]
    PeerLookup { addr: String },
    #[serde(rename = "status")]
    Status { counters: BTreeMap<String, u64> },
    #[serde(rename = "deregister")]
    Deregister { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "b")]
pub enum EpReply {
    #[serde(rename = "hello.ok")]
    HelloOk {
        session: String,
        server_time: u64,
        policy_ver: u64,
        auth_interval_s: u64,
        keepalive_s: u64,
    },
    #[serde(rename = "auth.challenge")]
    AuthChallenge { nonce: String, expires_in_s: u64 },
    #[serde(rename = "auth.result")]
    AuthResult {
        ok: bool,
        keys_left: u32,
        next_auth_s: u64,
    },
    #[serde(rename = "keyset.ok")]
    KeysetOk {
        set_id: String,
        idx: u32,
        ttl_s: u64,
        generated_at: String,
        expires_at: String,
        keys_wrapped_ep: String,
    },
    #[serde(rename = "pong")]
    Pong { policy_ver: u64 },
    #[serde(rename = "policy.bundle")]
    PolicyBundle {
        ver: u64,
        body: String,
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enc: Option<String>,
    },
    #[serde(rename = "not_modified")]
    NotModified,
    #[serde(rename = "cert.ok")]
    CertOk { cert: String, not_after: u64 },
    #[serde(rename = "peer.ok")]
    PeerOk {
        ep_id: String,
        tenant: String,
        ike_id: String,
        addr: String,
        allow: bool,
        idle_s: Option<u64>,
    },
    #[serde(rename = "status.ok")]
    StatusOk,
    #[serde(rename = "deregister.ok")]
    DeregisterOk,
    #[serde(rename = "error")]
    Error(ErrorReply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "b")]
pub enum EpPush {
    #[serde(rename = "policy.update")]
    PolicyUpdate { ver: u64 },
    #[serde(rename = "suspend")]
    Suspend { reason: String },
    #[serde(rename = "reauth")]
    Reauth { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub os: String,
    pub agent_ver: String,
    pub host: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub token: String,
    pub csr: String,
    pub device: Device,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterReply {
    pub ep_id: String,
    pub tenant: String,
    pub client_cert: String,
    pub ca_chain: String,
    pub cells: Vec<String>,
    pub policy_ver: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Envelope;
    use crate::error::ErrorCode;

    fn rt<T: Serialize + for<'a> Deserialize<'a> + PartialEq + std::fmt::Debug>(m: T) {
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<T>(&s).unwrap(), m);
    }

    #[test]
    fn every_request_round_trips() {
        rt(EpRequest::Hello {
            agent_ver: "1".into(),
            policy_ver: 2,
            set_id: Some("s".into()),
            keys_left: 5,
        });
        rt(EpRequest::AuthStart);
        rt(EpRequest::AuthAnswer {
            nonce: "n".into(),
            set_id: "s".into(),
            idx: 1,
            mac: "m".into(),
        });
        rt(EpRequest::KeysetGet {
            reason: KeysetReason::Threshold,
        });
        rt(EpRequest::KeysetGet {
            reason: KeysetReason::Lost,
        });
        rt(EpRequest::Ping {
            tunnels: 2,
            policy_ver: 3,
        });
        rt(EpRequest::PolicyGet {
            have_ver: 3,
            gz: false,
        });
        rt(EpRequest::PolicyGet {
            have_ver: 3,
            gz: true,
        });
        rt(EpRequest::PolicyAck { ver: 4 });
        rt(EpRequest::SuspendAck);
        rt(EpRequest::CertRenew { csr: "c".into() });
        rt(EpRequest::PeerLookup {
            addr: "10.0.0.1".into(),
        });
        rt(EpRequest::Status {
            counters: BTreeMap::from([("auth".to_string(), 9)]),
        });
        rt(EpRequest::Deregister {
            reason: "gone".into(),
        });
    }

    #[test]
    fn every_reply_round_trips() {
        rt(EpReply::HelloOk {
            session: "x".into(),
            server_time: 1,
            policy_ver: 2,
            auth_interval_s: 10,
            keepalive_s: 60,
        });
        rt(EpReply::AuthChallenge {
            nonce: "n".into(),
            expires_in_s: 30,
        });
        rt(EpReply::AuthResult {
            ok: true,
            keys_left: 4,
            next_auth_s: 10,
        });
        rt(EpReply::KeysetOk {
            set_id: "s".into(),
            idx: 0,
            ttl_s: 30,
            generated_at: "2026-12-10T09:15:00Z".into(),
            expires_at: "2026-12-10T09:15:30Z".into(),
            keys_wrapped_ep: "k".into(),
        });
        rt(EpReply::Pong { policy_ver: 1 });
        rt(EpReply::PolicyBundle {
            ver: 1,
            body: "b".into(),
            sig: "s".into(),
            enc: None,
        });
        rt(EpReply::PolicyBundle {
            ver: 1,
            body: "b".into(),
            sig: "s".into(),
            enc: Some("gzip".into()),
        });
        rt(EpReply::NotModified);
        rt(EpReply::CertOk {
            cert: "c".into(),
            not_after: 9,
        });
        rt(EpReply::PeerOk {
            ep_id: "e".into(),
            tenant: "t".into(),
            ike_id: "i".into(),
            addr: "a".into(),
            allow: true,
            idle_s: None,
        });
        rt(EpReply::StatusOk);
        rt(EpReply::DeregisterOk);
        rt(EpReply::Error(ErrorReply::new(ErrorCode::KeyUsed, "used")));
    }

    #[test]
    fn every_push_round_trips() {
        rt(EpPush::PolicyUpdate { ver: 5 });
        rt(EpPush::Suspend { reason: "r".into() });
        rt(EpPush::Reauth { reason: "r".into() });
    }

    #[test]
    fn an_error_reply_carries_the_code_on_the_wire() {
        let e = Envelope::new(
            "1",
            2,
            EpReply::Error(ErrorReply::new(ErrorCode::NonceUnknown, "x").retry_after(5)),
        );
        let v: serde_json::Value = serde_json::to_value(&e).unwrap();
        assert_eq!(v["t"], "error");
        assert_eq!(v["b"]["code"], "nonce_unknown");
        assert_eq!(v["b"]["retry_after_s"], 5);
    }

    #[test]
    fn an_unknown_message_type_is_rejected() {
        assert!(serde_json::from_str::<EpRequest>(r#"{"t":"nope","b":{}}"#).is_err());
    }

    #[test]
    fn registration_bodies_round_trip() {
        rt(RegisterRequest {
            token: "t".into(),
            csr: "c".into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        });
        rt(RegisterReply {
            ep_id: "e".into(),
            tenant: "t".into(),
            client_cert: "c".into(),
            ca_chain: "a".into(),
            cells: vec!["cell-1".into()],
            policy_ver: 1,
        });
    }
}
