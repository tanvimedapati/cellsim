use common::tls;
use futures_util::{SinkExt, StreamExt};
use proto::envelope::{Envelope, PUSH_ID_PREFIX as PUSH};
use proto::ep::{EpPush, EpReply, EpRequest};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const EP_PATH: &str = "/v1/ep";
const CALL_PATH: &str = "/v1/ep/call";
const HEAD_END: &[u8] = b"\r\n\r\n";
const READ_CHUNK: usize = 4096;
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;
const OK_STATUS: u16 = 200;
const HEAD_END_LEN: usize = 4;
const ID_PREFIX: &str = "c";

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("connect: {0}")]
    Connect(String),
    #[error("send: {0}")]
    Send(String),
    #[error("timed out")]
    Timeout,
    #[error("closed")]
    Closed,
    #[error("bad reply: {0}")]
    Bad(String),
}

struct Pull {
    addr: SocketAddr,
    cfg: Arc<tokio_rustls::rustls::ClientConfig>,
    name: String,
    ca: Vec<u8>,
    conn: Option<TlsStream<TcpStream>>,
}

enum Wire {
    Ws(Box<WebSocketStream<TlsStream<TcpStream>>>),
    Pull(Box<Pull>),
}

pub struct Link {
    wire: Wire,
    next: u64,
    pushes: VecDeque<EpPush>,
}

pub fn request_bytes(host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {CALL_PATH} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[derive(Debug, PartialEq)]
pub struct Head {
    pub status: u16,
    pub length: usize,
    pub close: bool,
    pub body_at: usize,
}

pub fn parse_head(raw: &[u8]) -> Option<Head> {
    let end = raw.windows(HEAD_END_LEN).position(|w| w == HEAD_END)?;
    let text = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let (mut length, mut close) = (0, false);
    for line in lines {
        let (k, v) = line.split_once(':')?;
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => length = v.trim().parse().ok()?,
            "connection" => close = v.trim().eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    Some(Head {
        status,
        length,
        close,
        body_at: end + HEAD_END_LEN,
    })
}

impl Pull {
    async fn connect(&mut self) -> Result<(), LinkError> {
        if self.conn.is_some() {
            return Ok(());
        }
        let name = ServerName::try_from(self.name.clone())
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        let tcp = TcpStream::connect(self.addr)
            .await
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        let tls = TlsConnector::from(self.cfg.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        self.conn = Some(tls);
        Ok(())
    }

    async fn exchange(&mut self, body: &str) -> Result<String, LinkError> {
        self.connect().await?;
        let conn = self.conn.as_mut().ok_or(LinkError::Closed)?;
        conn.write_all(&request_bytes(&self.name, body))
            .await
            .map_err(|e| LinkError::Send(e.to_string()))?;
        let mut raw = Vec::new();
        let head = loop {
            if let Some(h) = parse_head(&raw) {
                break h;
            }
            if raw.len() > MAX_HEAD {
                return Err(LinkError::Bad("header too long".into()));
            }
            read_more(conn, &mut raw).await?;
        };
        if head.length > MAX_BODY {
            return Err(LinkError::Bad("body too long".into()));
        }
        while raw.len() < head.body_at + head.length {
            read_more(conn, &mut raw).await?;
        }
        if head.close {
            self.conn = None;
        }
        if head.status != OK_STATUS {
            return Err(LinkError::Bad(format!("status {}", head.status)));
        }
        String::from_utf8(raw[head.body_at..head.body_at + head.length].to_vec())
            .map_err(|e| LinkError::Bad(e.to_string()))
    }
}

async fn read_more(conn: &mut TlsStream<TcpStream>, raw: &mut Vec<u8>) -> Result<(), LinkError> {
    let mut chunk = [0u8; READ_CHUNK];
    let got = conn
        .read(&mut chunk)
        .await
        .map_err(|e| LinkError::Bad(e.to_string()))?;
    if got == 0 {
        return Err(LinkError::Closed);
    }
    raw.extend_from_slice(&chunk[..got]);
    Ok(())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Link {
    pub async fn open(
        addr: SocketAddr,
        cfg: Arc<tokio_rustls::rustls::ClientConfig>,
        server_name: &str,
        wait: Duration,
    ) -> Result<Self, LinkError> {
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        let attempt = async {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| LinkError::Connect(e.to_string()))?;
            let tls = TlsConnector::from(cfg)
                .connect(name, tcp)
                .await
                .map_err(|e| LinkError::Connect(e.to_string()))?;
            let url = format!("wss://{server_name}{EP_PATH}");
            let (ws, _) = tokio_tungstenite::client_async(url, tls)
                .await
                .map_err(|e| LinkError::Connect(e.to_string()))?;
            Ok(Self {
                wire: Wire::Ws(Box::new(ws)),
                next: 0,
                pushes: VecDeque::new(),
            })
        };
        tokio::time::timeout(wait, attempt)
            .await
            .map_err(|_| LinkError::Timeout)?
    }

    pub fn open_pull(
        addr: SocketAddr,
        cfg: Arc<tokio_rustls::rustls::ClientConfig>,
        server_name: &str,
        ca: Vec<u8>,
    ) -> Self {
        Self {
            wire: Wire::Pull(Box::new(Pull {
                addr,
                cfg,
                name: server_name.to_string(),
                ca,
                conn: None,
            })),
            next: 0,
            pushes: VecDeque::new(),
        }
    }

    pub fn is_pull(&self) -> bool {
        matches!(self.wire, Wire::Pull(_))
    }

    pub fn use_identity(&mut self, cert_pem: &str, key_pem: &str) {
        if let Wire::Pull(p) = &mut self.wire {
            let pair = (cert_pem.as_bytes(), key_pem.as_bytes());
            if let Ok(cfg) = tls::client_config(&p.ca, Some(pair)) {
                p.cfg = cfg;
                p.conn = None;
            }
        }
    }

    pub fn end_cycle(&mut self) {
        if let Wire::Pull(p) = &mut self.wire {
            p.conn = None;
        }
    }

    async fn ask_pull(&mut self, req: EpRequest, wait: Duration) -> Result<EpReply, LinkError> {
        self.next += 1;
        let id = format!("{ID_PREFIX}{}", self.next);
        let text = serde_json::to_string(&Envelope::new(id.clone(), now_ms(), req))
            .map_err(|e| LinkError::Send(e.to_string()))?;
        let Wire::Pull(pull) = &mut self.wire else {
            return Err(LinkError::Closed);
        };
        let attempt = async {
            let first = pull.exchange(&text).await;
            match first {
                Err(LinkError::Closed | LinkError::Send(_) | LinkError::Bad(_))
                    if pull.conn.is_some() =>
                {
                    pull.conn = None;
                    pull.exchange(&text).await
                }
                other => other,
            }
        };
        let raw = tokio::time::timeout(wait, attempt)
            .await
            .map_err(|_| LinkError::Timeout)??;
        let env: Envelope<EpReply> =
            serde_json::from_str(&raw).map_err(|e| LinkError::Bad(e.to_string()))?;
        if env.id != id {
            return Err(LinkError::Bad("reply for another request".into()));
        }
        Ok(env.msg)
    }

    pub async fn ask(&mut self, req: EpRequest, wait: Duration) -> Result<EpReply, LinkError> {
        if self.is_pull() {
            return self.ask_pull(req, wait).await;
        }
        self.next += 1;
        let id = format!("{ID_PREFIX}{}", self.next);
        let text = serde_json::to_string(&Envelope::new(id.clone(), now_ms(), req))
            .map_err(|e| LinkError::Send(e.to_string()))?;
        self.socket()?
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| LinkError::Send(e.to_string()))?;
        tokio::time::timeout(wait, self.reply_to(&id))
            .await
            .map_err(|_| LinkError::Timeout)?
    }

    fn stash(&mut self, text: &str) -> Result<Option<Envelope<EpReply>>, LinkError> {
        let head: Envelope<serde_json::Value> =
            serde_json::from_str(text).map_err(|e| LinkError::Bad(e.to_string()))?;
        if head.id.starts_with(PUSH) {
            let push: Envelope<EpPush> =
                serde_json::from_str(text).map_err(|e| LinkError::Bad(e.to_string()))?;
            self.pushes.push_back(push.msg);
            return Ok(None);
        }
        let reply = serde_json::from_str(text).map_err(|e| LinkError::Bad(e.to_string()))?;
        Ok(Some(reply))
    }

    fn socket(&mut self) -> Result<&mut WebSocketStream<TlsStream<TcpStream>>, LinkError> {
        match &mut self.wire {
            Wire::Ws(w) => Ok(w),
            Wire::Pull(_) => Err(LinkError::Closed),
        }
    }

    pub fn take_push(&mut self) -> Option<EpPush> {
        self.pushes.pop_front()
    }

    pub async fn next_push(&mut self) -> Result<EpPush, LinkError> {
        if self.is_pull() {
            return std::future::pending().await;
        }
        loop {
            if let Some(p) = self.pushes.pop_front() {
                return Ok(p);
            }
            match self.socket()?.next().await {
                None | Some(Ok(Message::Close(_))) => return Err(LinkError::Closed),
                Some(Err(e)) => return Err(LinkError::Bad(e.to_string())),
                Some(Ok(Message::Text(t))) => {
                    self.stash(t.as_str())?;
                }
                Some(Ok(_)) => {}
            }
        }
    }

    async fn reply_to(&mut self, id: &str) -> Result<EpReply, LinkError> {
        loop {
            match self.socket()?.next().await {
                None | Some(Ok(Message::Close(_))) => return Err(LinkError::Closed),
                Some(Err(e)) => return Err(LinkError::Bad(e.to_string())),
                Some(Ok(Message::Text(t))) => {
                    if let Some(env) = self.stash(t.as_str())? {
                        if env.id == id {
                            return Ok(env.msg);
                        }
                    }
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request() {
        let raw = String::from_utf8(request_bytes("epm", "{}")).unwrap();
        assert!(raw.starts_with("POST /v1/ep/call HTTP/1.1\r\n"));
        assert!(raw.contains("Content-Length: 2\r\n"));
        assert!(raw.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn head() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let h = parse_head(raw).unwrap();
        assert_eq!(h.status, 200);
        assert_eq!(h.length, 7);
        assert!(!h.close);
        assert_eq!(&raw[h.body_at..], b"{\"a\":1}");
    }

    #[test]
    fn partial() {
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nContent-Len").is_none());
    }

    #[test]
    fn closing() {
        let h = parse_head(b"HTTP/1.1 400 Bad\r\nconnection: close\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
        assert_eq!(h.status, 400);
        assert!(h.close);
    }
}
