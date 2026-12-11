use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    NoKey,
    BadMac,
}

pub trait KeyVerifier {
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>);
    fn verify(
        &self,
        set_id: &str,
        idx: u32,
        nonce: &[u8],
        ep_id: &str,
        mac_hex: &str,
    ) -> Result<(), VerifyError>;
}

impl<V: KeyVerifier> KeyVerifier for Arc<V> {
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>) {
        self.as_ref().install(set_id, keys)
    }

    fn verify(
        &self,
        set_id: &str,
        idx: u32,
        nonce: &[u8],
        ep_id: &str,
        mac_hex: &str,
    ) -> Result<(), VerifyError> {
        self.as_ref().verify(set_id, idx, nonce, ep_id, mac_hex)
    }
}

#[derive(Default)]
pub struct SoftVerifier {
    sets: Mutex<HashMap<String, Vec<Vec<u8>>>>,
}

impl SoftVerifier {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyVerifier for SoftVerifier {
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>) {
        self.sets.lock().unwrap().insert(set_id.to_string(), keys);
    }

    fn verify(
        &self,
        set_id: &str,
        idx: u32,
        nonce: &[u8],
        ep_id: &str,
        mac_hex: &str,
    ) -> Result<(), VerifyError> {
        let sets = self.sets.lock().unwrap();
        let key = sets
            .get(set_id)
            .and_then(|k| k.get(idx as usize))
            .ok_or(VerifyError::NoKey)?;
        let got = hex::decode(mac_hex).map_err(|_| VerifyError::BadMac)?;
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| VerifyError::NoKey)?;
        mac.update(nonce);
        mac.update(ep_id.as_bytes());
        mac.verify_slice(&got).map_err(|_| VerifyError::BadMac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET: &str = "s-1";
    const EP: &str = "ep-0001";
    const NONCE: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn mac_of(key: &[u8], nonce: &[u8], ep: &str) -> String {
        let mut m = HmacSha256::new_from_slice(key).unwrap();
        m.update(nonce);
        m.update(ep.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    fn ready() -> SoftVerifier {
        let v = SoftVerifier::new();
        v.install(SET, vec![vec![1; 32], vec![2; 32]]);
        v
    }

    #[test]
    fn good() {
        let m = mac_of(&[2; 32], NONCE, EP);
        assert_eq!(ready().verify(SET, 1, NONCE, EP, &m), Ok(()));
    }

    #[test]
    fn wrong_key() {
        let m = mac_of(&[1; 32], NONCE, EP);
        assert_eq!(
            ready().verify(SET, 1, NONCE, EP, &m),
            Err(VerifyError::BadMac)
        );
    }

    #[test]
    fn other_ep() {
        let m = mac_of(&[1; 32], NONCE, "ep-0002");
        assert_eq!(
            ready().verify(SET, 0, NONCE, EP, &m),
            Err(VerifyError::BadMac)
        );
    }

    #[test]
    fn other_nonce() {
        let m = mac_of(&[1; 32], b"another nonce", EP);
        assert_eq!(
            ready().verify(SET, 0, NONCE, EP, &m),
            Err(VerifyError::BadMac)
        );
    }

    #[test]
    fn not_hex() {
        assert_eq!(
            ready().verify(SET, 0, NONCE, EP, "zz"),
            Err(VerifyError::BadMac)
        );
    }

    #[test]
    fn short() {
        let m = mac_of(&[1; 32], NONCE, EP);
        assert_eq!(
            ready().verify(SET, 0, NONCE, EP, &m[..32]),
            Err(VerifyError::BadMac)
        );
    }

    #[test]
    fn no_set() {
        let m = mac_of(&[1; 32], NONCE, EP);
        assert_eq!(
            ready().verify("s-9", 0, NONCE, EP, &m),
            Err(VerifyError::NoKey)
        );
    }

    #[test]
    fn no_idx() {
        let m = mac_of(&[1; 32], NONCE, EP);
        assert_eq!(
            ready().verify(SET, 2, NONCE, EP, &m),
            Err(VerifyError::NoKey)
        );
    }

    #[test]
    fn rfc4231() {
        let key = [0x0b; 20];
        let v = SoftVerifier::new();
        v.install(SET, vec![key.to_vec()]);
        let want = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(v.verify(SET, 0, b"Hi ", "There", want), Ok(()));
    }
}
