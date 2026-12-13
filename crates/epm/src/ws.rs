use crate::server::Failure;
use crate::session::{Handler, Out, Session, MODULE};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use common::ids::EpId;
use common::metrics::{Dir, Meter};
use proto::ep::{EpReply, EpRequest};
use proto::error::{ErrorCode, ErrorReply};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const QUEUE: usize = 32;
const OPEN: &str = "ws.open";
static LIVE: AtomicI64 = AtomicI64::new(0);

pub use common::serve::Peer;

impl<H: Handler + Send + Sync> Handler for Arc<H> {
    fn handle(
        &self,
        ep: &EpId,
        req: EpRequest,
    ) -> impl std::future::Future<Output = EpReply> + Send {
        self.as_ref().handle(ep, req)
    }
}

pub fn ep_router<H: Handler + Send + Sync + 'static>(handler: Arc<H>) -> Router {
    Router::new()
        .route("/v1/ep", get(upgrade::<H>))
        .with_state(handler)
}

async fn upgrade<H: Handler + Send + Sync + 'static>(
    State(h): State<Arc<H>>,
    Extension(peer): Extension<Peer>,
    ws: WebSocketUpgrade,
) -> Response {
    let meter = Meter::new(MODULE);
    meter.request(OPEN, Dir::In, common::metrics::OK);
    let Some(ep) = peer.0 else {
        let why = ErrorReply::new(ErrorCode::CertRequired, "a client certificate is required");
        meter.request(OPEN, Dir::Reply, common::metrics::REFUSED);
        return Failure(why).into_response();
    };
    meter.request(OPEN, Dir::Reply, common::metrics::OK);
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| pump(socket, ep, h))
}

fn text_of<T: serde::Serialize>(msg: &T) -> Option<Message> {
    serde_json::to_string(msg)
        .ok()
        .map(|s| Message::Text(s.into()))
}

fn track(step: i64) {
    let now = LIVE.fetch_add(step, Ordering::Relaxed) + step;
    Meter::new(MODULE).connections(now as f64);
}

async fn pump<H: Handler + Send + Sync + 'static>(socket: WebSocket, ep: EpId, h: Arc<H>) {
    track(1);
    drive(socket, ep, h).await;
    track(-1);
}

async fn drive<H: Handler + Send + Sync + 'static>(mut socket: WebSocket, ep: EpId, h: Arc<H>) {
    let (in_tx, in_rx) = mpsc::channel::<String>(QUEUE);
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(QUEUE);
    let (_push_tx, push_rx) = mpsc::channel(QUEUE);
    let session = tokio::spawn(Session::new(ep, h, push_rx).run(in_rx, out_tx));
    loop {
        tokio::select! {
            frame = socket.recv() => match frame {
                Some(Ok(Message::Text(t))) => {
                    if in_tx.send(t.as_str().to_string()).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
            out = out_rx.recv() => {
                let msg = match out {
                    Some(Out::Reply(r)) => text_of(&r),
                    Some(Out::Push(p)) => text_of(&p),
                    None => break,
                };
                let Some(msg) = msg else { continue };
                if socket.send(msg).await.is_err() {
                    break;
                }
            }
        }
    }
    drop(in_tx);
    let _ = session.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use futures_util::{SinkExt, StreamExt};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::Message as Wire;

    const WAIT: Duration = Duration::from_secs(2);
    const PING: &str = r#"{"v":1,"t":"ping","id":"a1","ts":1,"b":{"tunnels":0,"policy_ver":7}}"#;

    struct Echo;

    impl Handler for Echo {
        async fn handle(&self, _ep: &EpId, req: EpRequest) -> EpReply {
            match req {
                EpRequest::Ping { policy_ver, .. } => EpReply::Pong { policy_ver },
                _ => EpReply::StatusOk,
            }
        }
    }

    fn ping_with(id: &str) -> String {
        PING.replace("a1", id)
    }

    async fn serve(h: Arc<Echo>, who: Option<&str>) -> SocketAddr {
        let peer = Peer(who.map(EpId::new));
        let app = ep_router(h).layer(Extension(peer));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    async fn dial(addr: SocketAddr) -> Result<Client, WsError> {
        let url = format!("ws://{addr}/v1/ep");
        tokio_tungstenite::connect_async(url).await.map(|(c, _)| c)
    }

    async fn next_text(c: &mut Client) -> String {
        loop {
            let m = tokio::time::timeout(WAIT, c.next()).await.unwrap();
            if let Some(Ok(Wire::Text(t))) = m {
                return t.as_str().to_string();
            }
            assert!(m.is_some(), "connection closed");
        }
    }

    #[tokio::test]
    async fn pong() {
        let addr = serve(Arc::new(Echo), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        c.send(Wire::Text(PING.into())).await.unwrap();
        let reply = next_text(&mut c).await;
        assert!(reply.contains(r#""id":"a1""#), "{reply}");
        assert!(reply.contains(r#""t":"pong""#), "{reply}");
    }

    #[tokio::test]
    async fn order() {
        let addr = serve(Arc::new(Echo), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        for id in ["x1", "x2", "x3"] {
            c.send(Wire::Text(ping_with(id).into())).await.unwrap();
        }
        for id in ["x1", "x2", "x3"] {
            let reply = next_text(&mut c).await;
            assert!(reply.contains(&format!(r#""id":"{id}""#)), "{reply}");
        }
    }

    #[tokio::test]
    async fn junk() {
        let addr = serve(Arc::new(Echo), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        c.send(Wire::Text("not json".into())).await.unwrap();
        c.send(Wire::Text(PING.into())).await.unwrap();
        assert!(next_text(&mut c).await.contains(r#""id":"a1""#));
    }

    #[tokio::test]
    async fn binary() {
        let addr = serve(Arc::new(Echo), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        c.send(Wire::Binary(vec![1, 2, 3].into())).await.unwrap();
        c.send(Wire::Text(PING.into())).await.unwrap();
        assert!(next_text(&mut c).await.contains(r#""id":"a1""#));
    }

    #[tokio::test]
    async fn no_cert() {
        let addr = serve(Arc::new(Echo), None).await;
        match dial(addr).await {
            Err(WsError::Http(res)) => assert_eq!(res.status(), StatusCode::UNAUTHORIZED),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn big() {
        let addr = serve(Arc::new(Echo), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        let huge = "x".repeat(MAX_FRAME_BYTES + 1);
        let _ = c.send(Wire::Text(huge.into())).await;
        let ended = tokio::time::timeout(WAIT, async {
            loop {
                match c.next().await {
                    Some(Ok(Wire::Text(_))) => panic!("answered an oversize frame"),
                    Some(Ok(_)) => continue,
                    _ => break,
                }
            }
        })
        .await;
        assert!(ended.is_ok());
    }

    #[tokio::test]
    async fn freed() {
        let h = Arc::new(Echo);
        let addr = serve(h.clone(), Some("ep-1")).await;
        let mut c = dial(addr).await.unwrap();
        c.send(Wire::Text(PING.into())).await.unwrap();
        next_text(&mut c).await;
        c.close(None).await.unwrap();
        drop(c);
        let freed = tokio::time::timeout(WAIT, async {
            while Arc::strong_count(&h) > 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(freed.is_ok(), "session not released");
    }
}
