use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::header::{CONNECTION, CONTENT_TYPE, HOST};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use proto::error::{ErrorCode, ErrorReply};
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const JSON: &str = "application/json";

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("connect: {0}")]
    Connect(String),
    #[error("io: {0}")]
    Io(String),
    #[error("timed out")]
    Timeout,
    #[error("bad name: {0}")]
    Name(String),
}

impl ClientError {
    pub fn before_send(&self) -> bool {
        matches!(self, ClientError::Connect(_))
    }
}

#[derive(Debug)]
pub enum CallFailure {
    Transport(ClientError),
    Remote(ErrorReply),
}

impl CallFailure {
    pub fn into_reply(self) -> ErrorReply {
        match self {
            CallFailure::Remote(r) => r,
            CallFailure::Transport(e) => {
                ErrorReply::new(ErrorCode::UpstreamUnavailable, e.to_string())
            }
        }
    }
}

#[derive(Debug)]
pub struct Raw {
    pub status: u16,
    pub body: Bytes,
}

#[derive(Clone)]
pub struct HttpClient {
    addr: SocketAddr,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    timeout: Duration,
}

impl HttpClient {
    pub fn plain(addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            addr,
            tls: None,
            timeout,
        }
    }

    pub fn tls(
        addr: SocketAddr,
        cfg: Arc<rustls::ClientConfig>,
        server_name: &str,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|e| ClientError::Name(e.to_string()))?;
        Ok(Self {
            addr,
            tls: Some((TlsConnector::from(cfg), name)),
            timeout,
        })
    }

    pub async fn post(&self, path: &str, body: Vec<u8>) -> Result<Raw, ClientError> {
        self.request(Method::POST, path, body).await
    }

    pub async fn put(&self, path: &str, body: Vec<u8>) -> Result<Raw, ClientError> {
        self.request(Method::PUT, path, body).await
    }

    pub async fn delete(&self, path: &str) -> Result<Raw, ClientError> {
        self.request(Method::DELETE, path, Vec::new()).await
    }

    pub async fn get(&self, path: &str) -> Result<Raw, ClientError> {
        self.request(Method::GET, path, Vec::new()).await
    }

    async fn request(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Raw, ClientError> {
        tokio::time::timeout(self.timeout, self.exchange(method, path, body))
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Raw, ClientError> {
        let tcp = TcpStream::connect(self.addr)
            .await
            .map_err(|e| ClientError::Connect(e.to_string()))?;
        match &self.tls {
            Some((connector, name)) => {
                let stream = connector
                    .connect(name.clone(), tcp)
                    .await
                    .map_err(|e| ClientError::Connect(e.to_string()))?;
                self.send(stream, method, path, body).await
            }
            None => self.send(tcp, method, path, body).await,
        }
    }

    async fn send<S>(
        &self,
        io: S,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Raw, ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| ClientError::Connect(e.to_string()))?;
        tokio::spawn(conn);
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, self.addr.to_string())
            .header(CONTENT_TYPE, JSON)
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| ClientError::Io(e.to_string()))?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| ClientError::Io(e.to_string()))?;
        let status = res.status().as_u16();
        let body = res
            .into_body()
            .collect()
            .await
            .map_err(|e| ClientError::Io(e.to_string()))?
            .to_bytes();
        Ok(Raw { status, body })
    }

    pub async fn call<Q: Serialize, A: DeserializeOwned>(
        &self,
        path: &str,
        req: &Q,
    ) -> Result<A, CallFailure> {
        let body = serde_json::to_vec(req)
            .map_err(|e| CallFailure::Transport(ClientError::Io(e.to_string())))?;
        let raw = self
            .post(path, body)
            .await
            .map_err(CallFailure::Transport)?;
        if (200..300).contains(&raw.status) {
            return serde_json::from_slice(&raw.body)
                .map_err(|e| CallFailure::Transport(ClientError::Io(e.to_string())));
        }
        match serde_json::from_slice::<ErrorReply>(&raw.body) {
            Ok(reply) => Err(CallFailure::Remote(reply)),
            Err(_) => Err(CallFailure::Remote(ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                format!("upstream answered {}", raw.status),
            ))),
        }
    }
}
