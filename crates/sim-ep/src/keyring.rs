//keyring for managing kauth keys
//author : tanvi medapati
use hmac::{Hmac, Mac};
use proto::ep::KeysetReason;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub set_id: String,
    pub idx: u32,
    pub mac: String,
}

struct Set {
    id: String,
    keys: Vec<Vec<u8>>,
    next: usize,
    expires_at_s: u64,
}

pub struct KeyRing {
    threshold: u32,
    set: Option<Set>,
}

impl KeyRing {
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold,
            set: None,
        }
    }

    pub fn install(&mut self, id: &str, keys: Vec<Vec<u8>>, expires_at_s: u64) {
        self.set = Some(Set {
            id: id.to_string(),
            keys,
            next: 0,
            expires_at_s,
        });
    }

    pub fn clear(&mut self) {
        self.set = None;
    }

    pub fn left(&self) -> u32 {
        self.set
            .as_ref()
            .map_or(0, |s| (s.keys.len() - s.next) as u32)
    }

    pub fn reason(&self, now_s: u64) -> Option<KeysetReason> {
        let Some(set) = &self.set else {
            return Some(KeysetReason::First);
        };
        if now_s >= set.expires_at_s {
            Some(KeysetReason::Expired)
        } else if self.left() <= self.threshold {
            Some(KeysetReason::Threshold)
        } else {
            None
        }
    }

    pub fn answer(&mut self, now_s: u64, nonce: &[u8], ep_id: &str) -> Option<Answer> {
        let set = self.set.as_mut()?;
        if now_s >= set.expires_at_s || set.next >= set.keys.len() {
            return None;
        }
        let idx = set.next;
        set.next += 1;
        let mut mac = HmacSha256::new_from_slice(&set.keys[idx]).ok()?;
        mac.update(nonce);
        mac.update(ep_id.as_bytes());
        Some(Answer {
            set_id: set.id.clone(),
            idx: idx as u32,
            mac: hex::encode(mac.finalize().into_bytes()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THRESHOLD: u32 = 2;
    const SET_SIZE: usize = 5;
    const NOW: u64 = 100;
    const EXPIRES: u64 = 130;
    const EP: &str = "ep-0001";
    const NONCE: &[u8] = b"nonce";
    const RFC4231_MAC: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

    fn keys() -> Vec<Vec<u8>> {
        (0..SET_SIZE).map(|i| vec![i as u8; 32]).collect()
    }

    fn ring() -> KeyRing {
        let mut r = KeyRing::new(THRESHOLD);
        r.install("s1", keys(), EXPIRES);
        r
    }

    #[test]
    fn first() {
        assert_eq!(
            KeyRing::new(THRESHOLD).reason(NOW),
            Some(KeysetReason::First)
        );
    }

    #[test]
    fn full() {
        assert_eq!(ring().reason(NOW), None);
    }

    #[test]
    fn in_order() {
        let mut r = ring();
        assert_eq!(r.answer(NOW, NONCE, EP).unwrap().idx, 0);
        assert_eq!(r.answer(NOW, NONCE, EP).unwrap().idx, 1);
        assert_eq!(r.left(), (SET_SIZE - 2) as u32);
    }

    #[test]
    fn threshold() {
        let mut r = ring();
        for _ in 0..(SET_SIZE as u32 - THRESHOLD - 1) {
            r.answer(NOW, NONCE, EP);
        }
        assert_eq!(r.reason(NOW), None);
        r.answer(NOW, NONCE, EP);
        assert_eq!(r.left(), THRESHOLD);
        assert_eq!(r.reason(NOW), Some(KeysetReason::Threshold));
    }

    #[test]
    fn expired() {
        assert_eq!(ring().reason(EXPIRES), Some(KeysetReason::Expired));
    }

    #[test]
    fn late() {
        assert_eq!(ring().answer(EXPIRES, NONCE, EP), None);
    }

    #[test]
    fn empty() {
        let mut r = ring();
        for _ in 0..SET_SIZE {
            assert!(r.answer(NOW, NONCE, EP).is_some());
        }
        assert_eq!(r.answer(NOW, NONCE, EP), None);
    }

    #[test]
    fn reinstall() {
        let mut r = ring();
        r.answer(NOW, NONCE, EP);
        r.install("s2", keys(), EXPIRES);
        let a = r.answer(NOW, NONCE, EP).unwrap();
        assert_eq!((a.set_id.as_str(), a.idx), ("s2", 0));
    }

    #[test]
    fn rfc_vector() {
        let mut r = KeyRing::new(THRESHOLD);
        r.install("s", vec![vec![0x0b; 20]], EXPIRES);
        assert_eq!(r.answer(NOW, b"Hi ", "There").unwrap().mac, RFC4231_MAC);
    }

    #[test]
    fn mac_inputs() {
        let a = ring().answer(NOW, NONCE, EP).unwrap().mac;
        assert_ne!(a, ring().answer(NOW, b"other", EP).unwrap().mac);
        assert_ne!(a, ring().answer(NOW, NONCE, "ep-0002").unwrap().mac);
    }
}
