use redis::aio::MultiplexedConnection;
use redis::{Client, RedisError};
use std::future::Future;

const KEY_PREFIX: &str = "fail:";

#[derive(Debug)]
pub struct FailureError(pub String);

impl From<RedisError> for FailureError {
    fn from(e: RedisError) -> Self {
        FailureError(e.to_string())
    }
}

pub trait FailureCounter {
    fn record(
        &self,
        ep_id: &str,
        lockout_s: u64,
    ) -> impl Future<Output = Result<u32, FailureError>> + Send;

    fn count(&self, ep_id: &str) -> impl Future<Output = Result<u32, FailureError>> + Send;

    fn clear(&self, ep_id: &str) -> impl Future<Output = Result<(), FailureError>> + Send;

    fn remaining_s(&self, ep_id: &str) -> impl Future<Output = Result<u64, FailureError>> + Send;
}

#[derive(Clone)]
pub struct RedisFailures {
    conn: MultiplexedConnection,
}

impl RedisFailures {
    pub async fn connect(host: &str, port: u16) -> Result<Self, FailureError> {
        let client = Client::open(format!("redis://{host}:{port}"))?;
        let conn = client.get_multiplexed_async_connection().await?;
        Ok(Self { conn })
    }
}

fn key(ep_id: &str) -> String {
    format!("{KEY_PREFIX}{ep_id}")
}

impl FailureCounter for RedisFailures {
    async fn record(&self, ep_id: &str, lockout_s: u64) -> Result<u32, FailureError> {
        let mut c = self.conn.clone();
        let (n, _): (u32, bool) = redis::pipe()
            .atomic()
            .incr(key(ep_id), 1)
            .expire(key(ep_id), lockout_s as i64)
            .query_async(&mut c)
            .await?;
        Ok(n)
    }

    async fn count(&self, ep_id: &str) -> Result<u32, FailureError> {
        let mut c = self.conn.clone();
        let n: Option<u32> = redis::cmd("GET")
            .arg(key(ep_id))
            .query_async(&mut c)
            .await?;
        Ok(n.unwrap_or(0))
    }

    async fn clear(&self, ep_id: &str) -> Result<(), FailureError> {
        let mut c = self.conn.clone();
        let _: u32 = redis::cmd("DEL")
            .arg(key(ep_id))
            .query_async(&mut c)
            .await?;
        Ok(())
    }

    async fn remaining_s(&self, ep_id: &str) -> Result<u64, FailureError> {
        let mut c = self.conn.clone();
        let left: i64 = redis::cmd("TTL")
            .arg(key(ep_id))
            .query_async(&mut c)
            .await?;
        Ok(left.max(0) as u64)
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
    const LOCKOUT_S: u64 = 60;
    const SHORT_S: u64 = 1;
    const WAIT_PAST: Duration = Duration::from_millis(1500);

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn ep() -> String {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        format!("f-{}-{n}", std::process::id())
    }

    async fn store() -> RedisFailures {
        let port = Settings::parse(LAB_1K, "lab-1k").unwrap().db.redis_port;
        RedisFailures::connect(HOST, port).await.unwrap()
    }

    #[tokio::test]
    async fn counts() {
        let (s, e) = (store().await, ep());
        for want in 1..=3 {
            assert_eq!(s.record(&e, LOCKOUT_S).await.unwrap(), want);
        }
        assert_eq!(s.count(&e).await.unwrap(), 3);
        s.clear(&e).await.unwrap();
    }

    #[tokio::test]
    async fn zero() {
        let (s, e) = (store().await, ep());
        assert_eq!(s.count(&e).await.unwrap(), 0);
        assert_eq!(s.remaining_s(&e).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn cleared() {
        let (s, e) = (store().await, ep());
        s.record(&e, LOCKOUT_S).await.unwrap();
        s.clear(&e).await.unwrap();
        assert_eq!(s.count(&e).await.unwrap(), 0);
        assert_eq!(s.record(&e, LOCKOUT_S).await.unwrap(), 1);
        s.clear(&e).await.unwrap();
    }

    #[tokio::test]
    async fn clear_none() {
        let (s, e) = (store().await, ep());
        s.clear(&e).await.unwrap();
    }

    #[tokio::test]
    async fn expires() {
        let (s, e) = (store().await, ep());
        s.record(&e, SHORT_S).await.unwrap();
        tokio::time::sleep(WAIT_PAST).await;
        assert_eq!(s.count(&e).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn left() {
        let (s, e) = (store().await, ep());
        s.record(&e, LOCKOUT_S).await.unwrap();
        let left = s.remaining_s(&e).await.unwrap();
        assert!(left > 0 && left <= LOCKOUT_S);
        s.clear(&e).await.unwrap();
    }

    #[tokio::test]
    async fn restart() {
        let (s, e) = (store().await, ep());
        s.record(&e, SHORT_S).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        s.record(&e, LOCKOUT_S).await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(s.count(&e).await.unwrap(), 2);
        s.clear(&e).await.unwrap();
    }

    #[tokio::test]
    async fn apart() {
        let (s, a, b) = (store().await, ep(), ep());
        s.record(&a, LOCKOUT_S).await.unwrap();
        s.record(&a, LOCKOUT_S).await.unwrap();
        assert_eq!(s.count(&b).await.unwrap(), 0);
        s.clear(&a).await.unwrap();
    }

    #[tokio::test]
    async fn race() {
        let (s, e) = (store().await, ep());
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (s, e) = (s.clone(), e.clone());
            tasks.push(tokio::spawn(async move {
                s.record(&e, LOCKOUT_S).await.unwrap()
            }));
        }
        let mut seen = Vec::new();
        for t in tasks {
            seen.push(t.await.unwrap());
        }
        seen.sort();
        assert_eq!(seen, (1..=16).collect::<Vec<u32>>());
        s.clear(&e).await.unwrap();
    }
}
