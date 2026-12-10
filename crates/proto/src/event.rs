use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Registered,
    AuthFailed,
    KeyReuseRefused,
    KeysetIssued,
    PolicyAcked,
    Suspended,
    PeerAllowed,
    PeerDenied,
    CertRenewed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub ts: u64,
    pub cell: String,
    pub module: String,
    pub kind: EventKind,
    pub ep_id: Option<String>,
    pub tenant: Option<String>,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_round_trips() {
        let e = Event {
            ts: 1,
            cell: "c".into(),
            module: "epm".into(),
            kind: EventKind::KeyReuseRefused,
            ep_id: Some("e".into()),
            tenant: None,
            detail: "d".into(),
        };
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&s).unwrap(), e);
    }
}
