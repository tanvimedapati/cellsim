use redis::aio::MultiplexedConnection;
use redis::{Client, RedisError};
use std::future::Future;

const KEY_PREFIX: &str = "nonce:";

#[derive(Debug)]
pub struct NonceError(pub String);

impl From<RedisError> for NonceError {
    fn from(e: RedisError) -> Self {
        NonceError(e.to_string())
    }
}

pub trait NonceStore {
    fn put(
        &self,
        ep_id: &str,
        nonce: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = Result<bool, NonceError>> + Send;

    fn take(&self, ep_id: &str)
        -> impl Future<Output = Result<Option<Vec<u8>>, NonceError>> + Send;
}

#[derive(Clone)]
pub struct RedisNonceStore {
    conn: MultiplexedConnection,
}

impl RedisNonceStore {
    pub async fn connect(host: &str, port: u16) -> Result<Self, NonceError> {
        let client = Client::open(format!("redis://{host}:{port}"))?;
        let conn = client.get_multiplexed_async_connection().await?;
        Ok(Self { conn })
    }
}

fn key(ep_id: &str) -> String {
    format!("{KEY_PREFIX}{ep_id}")
}

impl NonceStore for RedisNonceStore {
    async fn put(&self, ep_id: &str, nonce: &[u8], ttl_s: u64) -> Result<bool, NonceError> {
        let mut c = self.conn.clone();
        let done: Option<String> = redis::cmd("SET")
            .arg(key(ep_id))
            .arg(nonce)
            .arg("NX")
            .arg("EX")
            .arg(ttl_s)
            .query_async(&mut c)
            .await?;
        Ok(done.is_some())
    }

    async fn take(&self, ep_id: &str) -> Result<Option<Vec<u8>>, NonceError> {
        let mut c = self.conn.clone();
        let got: Option<Vec<u8>> = redis::cmd("GETDEL")
            .arg(key(ep_id))
            .query_async(&mut c)
            .await?;
        Ok(got)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::config::Settings;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TTL: u64 = 30;
    const SHORT_TTL: u64 = 1;
    const WAIT_PAST_TTL: Duration = Duration::from_millis(1500);
    const NONCE: &[u8] = b"0123456789abcdef0123456789abcdef";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn ep() -> String {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        format!("n-{}-{n}", std::process::id())
    }

    async fn store() -> RedisNonceStore {
        let port = Settings::parse(LAB_1K, "lab-1k").unwrap().db.redis_port;
        RedisNonceStore::connect(HOST, port).await.unwrap()
    }

    #[tokio::test]
    async fn round() {
        let (s, e) = (store().await, ep());
        assert!(s.put(&e, NONCE, TTL).await.unwrap());
        assert_eq!(s.take(&e).await.unwrap(), Some(NONCE.to_vec()));
    }

    #[tokio::test]
    async fn once() {
        let (s, e) = (store().await, ep());
        s.put(&e, NONCE, TTL).await.unwrap();
        s.take(&e).await.unwrap();
        assert_eq!(s.take(&e).await.unwrap(), None);
    }

    #[tokio::test]
    async fn none() {
        assert_eq!(store().await.take(&ep()).await.unwrap(), None);
    }

    #[tokio::test]
    async fn open() {
        let (s, e) = (store().await, ep());
        assert!(s.put(&e, NONCE, TTL).await.unwrap());
        assert!(!s.put(&e, b"other", TTL).await.unwrap());
        assert_eq!(s.take(&e).await.unwrap(), Some(NONCE.to_vec()));
    }

    #[tokio::test]
    async fn again() {
        let (s, e) = (store().await, ep());
        s.put(&e, NONCE, TTL).await.unwrap();
        s.take(&e).await.unwrap();
        assert!(s.put(&e, b"next", TTL).await.unwrap());
        assert_eq!(s.take(&e).await.unwrap(), Some(b"next".to_vec()));
    }

    #[tokio::test]
    async fn expires() {
        let (s, e) = (store().await, ep());
        s.put(&e, NONCE, SHORT_TTL).await.unwrap();
        tokio::time::sleep(WAIT_PAST_TTL).await;
        assert_eq!(s.take(&e).await.unwrap(), None);
    }

    #[tokio::test]
    async fn apart() {
        let (s, a, b) = (store().await, ep(), ep());
        s.put(&a, b"aaa", TTL).await.unwrap();
        s.put(&b, b"bbb", TTL).await.unwrap();
        assert_eq!(s.take(&b).await.unwrap(), Some(b"bbb".to_vec()));
        assert_eq!(s.take(&a).await.unwrap(), Some(b"aaa".to_vec()));
    }

    #[tokio::test]
    async fn race() {
        let (s, e) = (store().await, ep());
        s.put(&e, NONCE, TTL).await.unwrap();
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (s, e) = (s.clone(), e.clone());
            tasks.push(tokio::spawn(async move { s.take(&e).await.unwrap() }));
        }
        let mut wins = 0;
        for t in tasks {
            if t.await.unwrap().is_some() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1);
    }
}
