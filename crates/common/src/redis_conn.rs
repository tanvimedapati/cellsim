use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{Client, RedisError};
use std::time::Duration;

const RETRIES: usize = 3;
const RETRY_FACTOR_MS: u64 = 100;
const RETRY_BASE: u64 = 2;
const RETRY_CAP_MS: u64 = 1_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn connect(host: &str, port: u16) -> Result<ConnectionManager, RedisError> {
    let client = Client::open(format!("redis://{host}:{port}"))?;
    let cfg = ConnectionManagerConfig::new()
        .set_number_of_retries(RETRIES)
        .set_factor(RETRY_FACTOR_MS)
        .set_exponent_base(RETRY_BASE)
        .set_max_delay(RETRY_CAP_MS)
        .set_connection_timeout(CONNECT_TIMEOUT)
        .set_response_timeout(REPLY_TIMEOUT);
    ConnectionManager::new_with_config(client, cfg).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    const HOST: &str = "127.0.0.1";
    const PORT: u16 = 19955;
    const BOOT: Duration = Duration::from_millis(400);
    const BACK_WITHIN: Duration = Duration::from_secs(10);
    const POLL: Duration = Duration::from_millis(200);
    const FAIL_FAST: Duration = Duration::from_secs(8);

    fn start() -> Child {
        let dir = std::env::temp_dir();
        Command::new("redis-server")
            .args(["--port", &PORT.to_string(), "--bind", HOST])
            .args(["--save", "", "--appendonly", "no", "--dir"])
            .arg(dir)
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    async fn ping(c: &mut ConnectionManager) -> Result<String, RedisError> {
        redis::cmd("PING").query_async(c).await
    }

    #[tokio::test]
    async fn comes_back() {
        let mut server = start();
        tokio::time::sleep(BOOT).await;
        let mut c = connect(HOST, PORT).await.unwrap();
        assert!(ping(&mut c).await.is_ok());
        server.kill().unwrap();
        server.wait().unwrap();
        let t = Instant::now();
        assert!(ping(&mut c).await.is_err());
        assert!(t.elapsed() < FAIL_FAST);
        let mut server = start();
        let t = Instant::now();
        let mut back = false;
        while t.elapsed() < BACK_WITHIN {
            if ping(&mut c).await.is_ok() {
                back = true;
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        server.kill().unwrap();
        server.wait().unwrap();
        assert!(back);
    }
}
