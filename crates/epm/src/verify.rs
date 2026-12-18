use common::metrics::Meter;
use eki_stub::source::KEY_LEN;
use eki_stub::wrap::KeyWrapper;
use hmac::{Hmac, Mac};
use redis::aio::ConnectionManager;
use sha2::Sha256;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
const PURGE_EVERY: Duration = Duration::from_secs(60);
const SHARE_PREFIX: &str = "keyset:";
type HmacSha256 = Hmac<Sha256>;
pub struct Share {
    conn: ConnectionManager,
    wrapper: KeyWrapper,
}

impl Share {
    pub async fn connect(
        host: &str,
        port: u16,
        kek: [u8; KEY_LEN],
    ) -> Result<Self, redis::RedisError> {
        let conn = common::redis_conn::connect(host, port).await?;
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
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>, ttl_s: u64);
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
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>, ttl_s: u64) {
        self.as_ref().install(set_id, keys, ttl_s)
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

struct Held {
    keys: Vec<Vec<u8>>,
    until: Instant,
}

struct Book {
    sets: HashMap<String, Held>,
    purged: Instant,
}

impl Default for Book {
    fn default() -> Self {
        Self {
            sets: HashMap::new(),
            purged: Instant::now(),
        }
    }
}

#[derive(Default)]
pub struct SoftVerifier {
    book: Mutex<Book>,
    share: Option<Share>,
}

impl SoftVerifier {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn shared(share: Share) -> Self {
        Self {
            book: Mutex::default(),
            share: Some(share),
        }
    }

    pub fn held(&self) -> usize {
        self.book.lock().unwrap().sets.len()
    }
}

impl KeyVerifier for SoftVerifier {
    fn install(&self, set_id: &str, keys: Vec<Vec<u8>>, ttl_s: u64) {
        let now = Instant::now();
        let mut book = self.book.lock().unwrap();
        if now.duration_since(book.purged) >= PURGE_EVERY {
            book.sets.retain(|_, h| h.until > now);
            book.purged = now;
        }
        let until = now + Duration::from_secs(ttl_s);
        book.sets.insert(set_id.to_string(), Held { keys, until });
        Meter::new(crate::session::MODULE).key_sets(book.sets.len() as f64);
    }

    fn verify(
        &self,
        set_id: &str,
        idx: u32,
        nonce: &[u8],
        ep_id: &str,
        mac_hex: &str,
    ) -> Result<(), VerifyError> {
        let book = self.book.lock().unwrap();
        let key = book
            .sets
            .get(set_id)
            .filter(|h| h.until > Instant::now())
            .and_then(|h| h.keys.get(idx as usize))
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
        let key = format!("{SHARE_PREFIX}{set_id}");
        let got: Result<(Option<Vec<u8>>, i64), _> = redis::pipe()
            .cmd("GET")
            .arg(&key)
            .cmd("TTL")
            .arg(&key)
            .query_async(&mut c)
            .await;
        let Ok((Some(blob), left)) = got else {
            return false;
        };
        let (Some(keys), Ok(left)) = (s.wrapper.unwrap(&blob), u64::try_from(left)) else {
            return false;
        };
        if left == 0 {
            return false;
        }
        self.install(set_id, keys.iter().map(|k| k.to_vec()).collect(), left);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET: &str = "s-1";
    const EP: &str = "ep-0001";
    const LIFE_S: u64 = 1500;
    const NONCE: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn mac_of(key: &[u8], nonce: &[u8], ep: &str) -> String {
        let mut m = HmacSha256::new_from_slice(key).unwrap();
        m.update(nonce);
        m.update(ep.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    fn ready() -> SoftVerifier {
        let v = SoftVerifier::new();
        v.install(SET, vec![vec![1; 32], vec![2; 32]], LIFE_S);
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
    fn expired() {
        let v = SoftVerifier::new();
        v.install(SET, vec![vec![1; 32]], 0);
        let m = mac_of(&[1; 32], NONCE, EP);
        assert_eq!(v.verify(SET, 0, NONCE, EP, &m), Err(VerifyError::NoKey));
    }

    #[test]
    fn purged() {
        let v = SoftVerifier::new();
        v.install("old", vec![vec![1; 32]], 0);
        v.book.lock().unwrap().purged -= PURGE_EVERY;
        v.install(SET, vec![vec![1; 32]], LIFE_S);
        assert_eq!(v.held(), 1);
    }

    #[test]
    fn kept() {
        let v = SoftVerifier::new();
        v.install("old", vec![vec![1; 32]], 0);
        v.install(SET, vec![vec![1; 32]], LIFE_S);
        assert_eq!(v.held(), 2);
    }

    #[test]
    fn rfc4231() {
        let key = [0x0b; 20];
        let v = SoftVerifier::new();
        v.install(SET, vec![key.to_vec()], LIFE_S);
        let want = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(v.verify(SET, 0, b"Hi ", "There", want), Ok(()));
    }
}
#[cfg(test)]
mod share_tests {
    use super::*;
    use common::config::Settings;
    use redis::Client;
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
        a.install(id, keys().iter().map(|k| k.to_vec()).collect(), TTL);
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
