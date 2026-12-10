//source.rs makes keys.
//author : tanvi medapati

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const KEY_LEN: usize = 32;
pub const CELL_ROLE: &str = "cell";
pub const EP_ROLE: &str = "ep";
const SEP: u8 = 0;

type HmacSha256 = Hmac<Sha256>;

pub trait KeySource {
    fn key(&self, ep: &str, set: &str, idx: u32) -> [u8; KEY_LEN];
    fn kek(&self, role: &str, id: &str) -> [u8; KEY_LEN];

    fn keys(&self, ep: &str, set: &str, count: u32) -> Vec<[u8; KEY_LEN]> {
        (0..count).map(|i| self.key(ep, set, i)).collect()
    }
}

pub struct SeedSource {
    seed: Vec<u8>,
}

impl SeedSource {
    pub fn new(seed: &[u8]) -> Self {
        Self {
            seed: seed.to_vec(),
        }
    }

    fn derive(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut mac = HmacSha256::new_from_slice(&self.seed).expect("any key length");
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                mac.update(&[SEP]);
            }
            mac.update(p);
        }
        mac.finalize().into_bytes().into()
    }
}

impl KeySource for SeedSource {
    fn key(&self, ep: &str, set: &str, idx: u32) -> [u8; KEY_LEN] {
        self.derive(&[b"key", ep.as_bytes(), set.as_bytes(), &idx.to_be_bytes()])
    }

    fn kek(&self, role: &str, id: &str) -> [u8; KEY_LEN] {
        self.derive(&[b"kek", role.as_bytes(), id.as_bytes()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &[u8] = b"test-seed";
    const COUNT: u32 = 5;

    #[test]
    fn same() {
        let s = SeedSource::new(SEED);
        assert_eq!(s.key("ep-1", "s1", 0), s.key("ep-1", "s1", 0));
    }

    #[test]
    fn inputs() {
        let s = SeedSource::new(SEED);
        let k = s.key("ep-1", "s1", 0);
        assert_ne!(k, s.key("ep-2", "s1", 0));
        assert_ne!(k, s.key("ep-1", "s2", 0));
        assert_ne!(k, s.key("ep-1", "s1", 1));
    }

    #[test]
    fn seed() {
        let a = SeedSource::new(SEED).key("ep-1", "s1", 0);
        assert_ne!(a, SeedSource::new(b"other").key("ep-1", "s1", 0));
    }

    #[test]
    fn edges() {
        let s = SeedSource::new(SEED);
        assert_ne!(s.key("ep-1", "2s", 0), s.key("ep-12", "s", 0));
    }

    #[test]
    fn count() {
        let ks = SeedSource::new(SEED).keys("ep-1", "s1", COUNT);
        assert_eq!(ks.len(), COUNT as usize);
        assert!(ks.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn roles() {
        let s = SeedSource::new(SEED);
        assert_ne!(s.kek("cell", "c1"), s.kek("ep", "c1"));
        assert_ne!(s.kek("ep", "a"), s.kek("ep", "b"));
    }

    #[test]
    fn apart() {
        let s = SeedSource::new(SEED);
        assert_ne!(s.key("x", "y", 0), s.kek("x", "y"));
    }
}
