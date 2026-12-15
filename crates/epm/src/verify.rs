use eki_stub::source::KEY_LEN;
use eki_stub::wrap::KeyWrapper;
use hmac::{Hmac, Mac};
use redis::aio::MultiplexedConnection;
use redis::Client;
use sha2::Sha256;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
const SHARE_PREFIX: &str = "keyset:";
type HmacSha256 = Hmac<Sha256>;
pub struct Share {
    conn: MultiplexedConnection,
    wrapper: KeyWrapper,
}

impl Share {
    pub async fn connect(
        host: &str,
        port: u16,
        kek: [u8; KEY_LEN],
    ) -> Result<Self, redis::RedisError> {
        let client = Client::open(format!("redis://{host}:{port}"))?;
        let conn = client.get_multiplexed_async_connection().await?;
        Ok(Self {
            conn,
            wrapper: KeyWrapper::new(kek),
        })
    }
}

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
    fn publish(
        &self,
        _set_id: &str,
        _wrapped: &[u8],
        _ttl_s: u64,
    ) -> impl Future<Output = bool> + Send {
        async { true }
    }

    fn fetch(&self, _set_id: &str) -> impl Future<Output = bool> + Send {
        async { false }
    }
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
    fn publish(
        &self,
        set_id: &str,
        wrapped: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = bool> + Send {
        self.as_ref().publish(set_id, wrapped, ttl_s)
    }

    fn fetch(&self, set_id: &str) -> impl Future<Output = bool> + Send {
        self.as_ref().fetch(set_id)
    }
}

#[derive(Default)]
pub struct SoftVerifier {
    sets: Mutex<HashMap<String, Vec<Vec<u8>>>>,
    share: Option<Share>,
}

impl SoftVerifier {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn shared(share: Share) -> Self {
        Self {
            sets: Mutex::default(),
            share: Some(share),
        }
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
    async fn publish(&self, set_id: &str, wrapped: &[u8], ttl_s: u64) -> bool {
        let Some(s) = &self.share else {
            return true;
        };
        let mut c = s.conn.clone();
        redis::cmd("SET")
            .arg(format!("{SHARE_PREFIX}{set_id}"))
            .arg(wrapped)
            .arg("EX")
            .arg(ttl_s)
            .query_async::<()>(&mut c)
            .await
            .is_ok()
    }

    async fn fetch(&self, set_id: &str) -> bool {
        let Some(s) = &self.share else {
            return false;
        };
        let mut c = s.conn.clone();
        let got: Option<Vec<u8>> = redis::cmd("GET")
            .arg(format!("{SHARE_PREFIX}{set_id}"))
            .query_async(&mut c)
            .await
            .unwrap_or(None);
        let Some(keys) = got.and_then(|b| s.wrapper.unwrap(&b)) else {
            return false;
        };
        self.install(set_id, keys.iter().map(|k| k.to_vec()).collect());
        true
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
#[cfg(test)]
mod share_tests {
    use super::*;
    use common::config::Settings;
    use std::sync::atomic::{AtomicU32, Ordering};

    const LAB: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TTL: u64 = 30;
    const KEK: [u8; KEY_LEN] = [7; KEY_LEN];
    const OTHER_KEK: [u8; KEY_LEN] = [8; KEY_LEN];
    const EP: &str = "ep-0001";
    const NONCE: &[u8] = b"nonce";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn set() -> String {
        format!(
            "share-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    async fn node(kek: [u8; KEY_LEN]) -> SoftVerifier {
        let port = Settings::parse(LAB, "lab-1k").unwrap().db.redis_port;
        SoftVerifier::shared(Share::connect(HOST, port, kek).await.unwrap())
    }

    fn keys() -> [[u8; KEY_LEN]; 2] {
        [[1; KEY_LEN], [2; KEY_LEN]]
    }

    fn mac(i: usize) -> String {
        let mut m = HmacSha256::new_from_slice(&keys()[i]).unwrap();
        m.update(NONCE);
        m.update(EP.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    async fn issued(a: &SoftVerifier, id: &str) {
        a.install(id, keys().iter().map(|k| k.to_vec()).collect());
        let blob = KeyWrapper::new(KEK).wrap(&keys());
        assert!(a.publish(id, &blob, TTL).await);
    }

    #[tokio::test]
    async fn other_node() {
        let (a, b, id) = (node(KEK).await, node(KEK).await, set());
        issued(&a, &id).await;
        assert!(matches!(
            b.verify(&id, 1, NONCE, EP, &mac(1)),
            Err(VerifyError::NoKey)
        ));
        assert!(b.fetch(&id).await);
        assert!(b.verify(&id, 1, NONCE, EP, &mac(1)).is_ok());
        assert!(matches!(
            b.verify(&id, 1, NONCE, EP, &mac(0)),
            Err(VerifyError::BadMac)
        ));
    }

    #[tokio::test]
    async fn cipher_only() {
        let (a, id) = (node(KEK).await, set());
        issued(&a, &id).await;
        let port = Settings::parse(LAB, "lab-1k").unwrap().db.redis_port;
        let client = Client::open(format!("redis://{HOST}:{port}")).unwrap();
        let mut c = client.get_multiplexed_async_connection().await.unwrap();
        let blob: Vec<u8> = redis::cmd("GET")
            .arg(format!("{SHARE_PREFIX}{id}"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert!(!blob.is_empty());
        assert!(keys()
            .iter()
            .all(|k| !blob.windows(KEY_LEN).any(|w| w == k)));
    }

    #[tokio::test]
    async fn wrong_kek() {
        let (a, b, id) = (node(KEK).await, node(OTHER_KEK).await, set());
        issued(&a, &id).await;
        assert!(!b.fetch(&id).await);
    }

    #[tokio::test]
    async fn unknown() {
        assert!(!node(KEK).await.fetch("no-such-set").await);
    }

    #[tokio::test]
    async fn alone() {
        let v = SoftVerifier::new();
        assert!(v.publish("x", b"y", TTL).await);
        assert!(!v.fetch("x").await);
    }
}
