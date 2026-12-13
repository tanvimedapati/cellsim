use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, Client};
use std::future::Future;

#[derive(Debug)]
pub struct BusError(pub String);

impl From<redis::RedisError> for BusError {
    fn from(e: redis::RedisError) -> Self {
        BusError(e.to_string())
    }
}

pub trait Bus: Send + Sync {
    fn store(&self, key: &str, value: &str) -> impl Future<Output = Result<(), BusError>> + Send;

    fn publish(
        &self,
        channel: &str,
        payload: &str,
    ) -> impl Future<Output = Result<(), BusError>> + Send;
}

#[derive(Clone)]
pub struct RedisBus {
    conn: MultiplexedConnection,
}

impl RedisBus {
    pub async fn connect(host: &str, port: u16) -> Result<Self, BusError> {
        let client = Client::open(format!("redis://{host}:{port}"))?;
        Ok(Self {
            conn: client.get_multiplexed_async_connection().await?,
        })
    }
}

impl Bus for RedisBus {
    async fn store(&self, key: &str, value: &str) -> Result<(), BusError> {
        let mut c = self.conn.clone();
        c.set::<_, _, ()>(key, value).await?;
        Ok(())
    }

    async fn publish(&self, channel: &str, payload: &str) -> Result<(), BusError> {
        let mut c = self.conn.clone();
        c.publish::<_, _, ()>(channel, payload).await?;
        Ok(())
    }
}
