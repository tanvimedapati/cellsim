use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(20);

pub async fn call(
    host: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let body = body.unwrap_or("");
    let req = format!("{method} {path} HTTP/1.0\r\nHost: fleetd\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let run = async {
        let mut s = TcpStream::connect(host)
            .await
            .map_err(|e| format!("fleet agent unreachable: {e}"))?;
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut out = String::new();
        s.read_to_string(&mut out)
            .await
            .map_err(|e| e.to_string())?;
        let (head, rest) = out.split_once("\r\n\r\n").ok_or("bad reply")?;
        let code = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or("bad status")?;
        Ok::<_, String>((code, rest.to_string()))
    };
    tokio::time::timeout(WAIT, run)
        .await
        .map_err(|_| "fleet agent timed out".to_string())?
}
