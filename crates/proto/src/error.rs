use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnknownEndpoint,
    Suspended,
    LockedOut,
    NonceUnknown,
    BadMac,
    KeyUsed,
    KeysetExpired,
    TooManyKeysets,
    PeerDenied,
    NoGrant,
    CsrMismatch,
    PolicyStale,
    UpstreamUnavailable,
    Overloaded,
    TokenInvalid,
    TokenUsed,
    TokenExpired,
    CertRequired,
    UnknownCell,
    UnknownTenant,
    LabelInUse,
}

pub const ALL: [ErrorCode; 21] = [
    ErrorCode::UnknownEndpoint,
    ErrorCode::Suspended,
    ErrorCode::LockedOut,
    ErrorCode::NonceUnknown,
    ErrorCode::BadMac,
    ErrorCode::KeyUsed,
    ErrorCode::KeysetExpired,
    ErrorCode::TooManyKeysets,
    ErrorCode::PeerDenied,
    ErrorCode::NoGrant,
    ErrorCode::CsrMismatch,
    ErrorCode::PolicyStale,
    ErrorCode::UpstreamUnavailable,
    ErrorCode::Overloaded,
    ErrorCode::TokenInvalid,
    ErrorCode::TokenUsed,
    ErrorCode::TokenExpired,
    ErrorCode::CertRequired,
    ErrorCode::UnknownCell,
    ErrorCode::UnknownTenant,
    ErrorCode::LabelInUse,
];

impl ErrorCode {
    pub fn retry_helps(self) -> bool {
        matches!(
            self,
            ErrorCode::LockedOut
                | ErrorCode::TooManyKeysets
                | ErrorCode::UpstreamUnavailable
                | ErrorCode::Overloaded
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorReply {
    pub code: ErrorCode,
    pub msg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
}

impl ErrorReply {
    pub fn new(code: ErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            retry_after_s: None,
        }
    }

    pub fn retry_after(mut self, s: u64) -> Self {
        self.retry_after_s = Some(s);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_use_the_documented_spelling() {
        assert_eq!(
            serde_json::to_string(&ErrorCode::NonceUnknown).unwrap(),
            "\"nonce_unknown\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::UpstreamUnavailable).unwrap(),
            "\"upstream_unavailable\""
        );
    }

    #[test]
    fn every_code_round_trips() {
        for c in ALL {
            let s = serde_json::to_string(&c).unwrap();
            assert_eq!(serde_json::from_str::<ErrorCode>(&s).unwrap(), c);
        }
    }

    #[test]
    fn the_list_has_no_duplicates() {
        let mut v = ALL.to_vec();
        v.sort_by_key(|c| format!("{c:?}"));
        v.dedup();
        assert_eq!(v.len(), ALL.len());
    }

    #[test]
    fn waiting_helps_only_where_the_design_says() {
        assert!(ErrorCode::Overloaded.retry_helps());
        assert!(!ErrorCode::BadMac.retry_helps());
    }

    #[test]
    fn retry_after_is_left_out_when_absent() {
        let s = serde_json::to_string(&ErrorReply::new(ErrorCode::BadMac, "x")).unwrap();
        assert!(!s.contains("retry_after_s"));
    }
}
