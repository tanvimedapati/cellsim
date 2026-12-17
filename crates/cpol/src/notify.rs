use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use std::future::Future;

#[derive(Debug)]
pub struct NotifyError(pub String);

pub trait Notify: Send + Sync {
    fn store(&self, key: &str, value: &str)
        -> impl Future<Output = Result<(), NotifyError>> + Send;

    fn publish(
        &self,
        channel: &str,
        payload: &str,
    ) -> impl Future<Output = Result<(), NotifyError>> + Send;

    fn has(&self, key: &str) -> impl Future<Output = Result<bool, NotifyError>> + Send;
}

#[derive(Clone)]
pub struct RedisNotify {
    conn: ConnectionManager,
}

impl RedisNotify {
    pub async fn connect(host: &str, port: u16) -> Result<Self, NotifyError> {
        let err = |e: redis::RedisError| NotifyError(e.to_string());
        let conn = common::redis_conn::connect(host, port).await.map_err(err)?;
        Ok(Self { conn })
    }
}

impl Notify for RedisNotify {
    async fn store(&self, key: &str, value: &str) -> Result<(), NotifyError> {
        let mut c = self.conn.clone();
        c.set::<_, _, ()>(key, value)
            .await
            .map_err(|e| NotifyError(e.to_string()))
    }

    async fn publish(&self, channel: &str, payload: &str) -> Result<(), NotifyError> {
        let mut c = self.conn.clone();
        c.publish::<_, _, ()>(channel, payload)
            .await
            .map_err(|e| NotifyError(e.to_string()))
    }

    async fn has(&self, key: &str) -> Result<bool, NotifyError> {
        let mut c = self.conn.clone();
        c.exists(key).await.map_err(|e| NotifyError(e.to_string()))
    }
}
