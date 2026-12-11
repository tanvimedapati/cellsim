use futures_util::{SinkExt, StreamExt};
use proto::envelope::Envelope;
use proto::ep::{EpReply, EpRequest};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const EP_PATH: &str = "/v1/ep";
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

pub struct Link {
    ws: WebSocketStream<TlsStream<TcpStream>>,
    next: u64,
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
            Ok(Self { ws, next: 0 })
        };
        tokio::time::timeout(wait, attempt)
            .await
            .map_err(|_| LinkError::Timeout)?
    }

    pub async fn ask(&mut self, req: EpRequest, wait: Duration) -> Result<EpReply, LinkError> {
        self.next += 1;
        let id = format!("{ID_PREFIX}{}", self.next);
        let text = serde_json::to_string(&Envelope::new(id.clone(), now_ms(), req))
            .map_err(|e| LinkError::Send(e.to_string()))?;
        self.ws
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| LinkError::Send(e.to_string()))?;
        tokio::time::timeout(wait, self.reply_to(&id))
            .await
            .map_err(|_| LinkError::Timeout)?
    }

    async fn reply_to(&mut self, id: &str) -> Result<EpReply, LinkError> {
        loop {
            match self.ws.next().await {
                None | Some(Ok(Message::Close(_))) => return Err(LinkError::Closed),
                Some(Err(e)) => return Err(LinkError::Bad(e.to_string())),
                Some(Ok(Message::Text(t))) => {
                    let env: Envelope<EpReply> = serde_json::from_str(t.as_str())
                        .map_err(|e| LinkError::Bad(e.to_string()))?;
                    if env.id == id {
                        return Ok(env.msg);
                    }
                }
                Some(Ok(_)) => {}
            }
        }
    }
}
