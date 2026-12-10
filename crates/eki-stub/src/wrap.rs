//wraps keys for cell and EP
//author : tanvi medapati
use crate::source::KEY_LEN;
use aes_kw::KekAes256;

pub struct KeyWrapper {
    kek: KekAes256,
}

impl KeyWrapper {
    pub fn new(kek: [u8; KEY_LEN]) -> Self {
        Self { kek: kek.into() }
    }

    pub fn wrap(&self, keys: &[[u8; KEY_LEN]]) -> Vec<u8> {
        let plain: Vec<u8> = keys.iter().flatten().copied().collect();
        self.kek.wrap_vec(&plain).expect("whole 8-byte blocks")
    }

    pub fn unwrap(&self, wrapped: &[u8]) -> Option<Vec<[u8; KEY_LEN]>> {
        let plain = self.kek.unwrap_vec(wrapped).ok()?;
        let (keys, rest) = plain.as_chunks::<KEY_LEN>();
        rest.is_empty().then(|| keys.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNT: u8 = 5;
    const DATA: &str = "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f";
    const WANT: &str =
        "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21";

    fn kek() -> [u8; KEY_LEN] {
        core::array::from_fn(|i| i as u8)
    }

    fn keys() -> Vec<[u8; KEY_LEN]> {
        (0..COUNT).map(|i| [i; KEY_LEN]).collect()
    }

    #[test]
    fn round() {
        let w = KeyWrapper::new(kek());
        assert_eq!(w.unwrap(&w.wrap(&keys())), Some(keys()));
    }

    #[test]
    fn rfc_3394() {
        let data: [u8; KEY_LEN] = hex::decode(DATA).unwrap().try_into().unwrap();
        let got = KeyWrapper::new(kek()).wrap(&[data]);
        assert_eq!(hex::encode(got), WANT);
    }

    #[test]
    fn wrong_kek() {
        let a = KeyWrapper::new(kek()).wrap(&keys());
        let other = KeyWrapper::new([9; KEY_LEN]);
        assert_eq!(other.unwrap(&a), None);
    }

    #[test]
    fn tamper() {
        let w = KeyWrapper::new(kek());
        let mut a = w.wrap(&keys());
        a[0] ^= 1;
        assert_eq!(w.unwrap(&a), None);
    }

    #[test]
    fn grows() {
        let w = KeyWrapper::new(kek());
        let n = keys().len() * KEY_LEN;
        assert_eq!(w.wrap(&keys()).len(), n + 8);
    }
}
