use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 1;
pub const PUSH_ID_PREFIX: &str = "push-";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub v: u8,
    pub id: String,
    pub ts: u64,
    #[serde(flatten)]
    pub msg: T,
}

impl<T> Envelope<T> {
    pub fn new(id: impl Into<String>, ts: u64, msg: T) -> Self {
        Self {
            v: VERSION,
            id: id.into(),
            ts,
            msg,
        }
    }

    pub fn reply<R>(&self, ts: u64, msg: R) -> Envelope<R> {
        Envelope {
            v: VERSION,
            id: self.id.clone(),
            ts,
            msg,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ep::EpRequest;

    const SAMPLE: &str = r#"{"v":1,"t":"auth.answer","id":"7f3c","ts":1765280400123,"b":{"nonce":"AAAA","set_id":"s1","idx":0,"mac":"BBBB"}}"#;

    #[test]
    fn the_documented_wire_form_parses() {
        let e: Envelope<EpRequest> = serde_json::from_str(SAMPLE).unwrap();
        assert_eq!(e.id, "7f3c");
        assert!(matches!(e.msg, EpRequest::AuthAnswer { idx: 0, .. }));
    }

    #[test]
    fn it_serializes_to_the_same_form() {
        let e: Envelope<EpRequest> = serde_json::from_str(SAMPLE).unwrap();
        let back: serde_json::Value = serde_json::to_value(&e).unwrap();
        let want: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
        assert_eq!(back, want);
    }

    #[test]
    fn a_reply_keeps_the_request_id() {
        let e: Envelope<EpRequest> = serde_json::from_str(SAMPLE).unwrap();
        let r = e.reply(1, EpRequest::AuthStart);
        assert_eq!(r.id, "7f3c");
    }
}
