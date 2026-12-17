use crate::push::Registry;
use crate::server::Failure;
use crate::session::{kind_name, now_ms, Handler, Out, Session, MODULE};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use common::ids::EpId;
use common::metrics::{Dir, Meter};
use proto::envelope::Envelope;
use proto::ep::{EpPush, EpReply, EpRequest};
use proto::error::{ErrorCode, ErrorReply};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const CALL_PATH: &str = "/v1/ep/call";
const QUEUE: usize = 32;
const SUSPEND_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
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

    fn tenant_of(&self, ep: &EpId) -> impl std::future::Future<Output = Option<String>> + Send {
        self.as_ref().tenant_of(ep)
    }
}

struct Hub<H> {
    handler: Arc<H>,
    registry: Registry,
}

pub fn ep_router<H: Handler + Send + Sync + 'static>(handler: Arc<H>) -> Router {
    ep_router_with(handler, Registry::default())
}

pub fn ep_router_with<H: Handler + Send + Sync + 'static>(
    handler: Arc<H>,
    registry: Registry,
) -> Router {
    Router::new()
        .route("/v1/ep", get(upgrade::<H>))
        .route(CALL_PATH, post(call::<H>))
        .with_state(Arc::new(Hub { handler, registry }))
}

async fn upgrade<H: Handler + Send + Sync + 'static>(
    State(hub): State<Arc<Hub<H>>>,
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
        .on_upgrade(move |socket| pump(socket, ep, hub))
}

async fn call<H: Handler + Send + Sync + 'static>(
    State(hub): State<Arc<Hub<H>>>,
    Extension(peer): Extension<Peer>,
    body: String,
) -> Response {
    let Some(ep) = peer.0 else {
        let why = ErrorReply::new(ErrorCode::CertRequired, "a client certificate is required");
        return Failure(why).into_response();
    };
    if body.len() > MAX_FRAME_BYTES {
        return axum::http::StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(req) = serde_json::from_str::<Envelope<EpRequest>>(&body) else {
        Meter::new(MODULE).request("unreadable", Dir::In, "bad");
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    };
    let meter = Meter::new(MODULE);
    let kind = kind_name(&req.msg);
    meter.request(kind, Dir::In, common::metrics::OK);
    let started = std::time::Instant::now();
    let reply = hub.handler.handle(&ep, req.msg.clone()).await;
    let ok = !matches!(reply, EpReply::Error(_));
    meter.request(kind, Dir::Reply, common::metrics::result_of(ok));
    meter.timed(kind, started.elapsed());
    axum::Json(req.reply(now_ms(), reply)).into_response()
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

async fn pump<H: Handler + Send + Sync + 'static>(socket: WebSocket, ep: EpId, hub: Arc<Hub<H>>) {
    track(1);
    let (push_tx, push_rx) = mpsc::channel(QUEUE);
    let attached = hub
        .handler
        .tenant_of(&ep)
        .await
        .map(|t| hub.registry.attach(ep.as_str(), &t, push_tx.clone()));
    drive(socket, ep.clone(), hub.handler.clone(), push_rx).await;
    if let Some(token) = attached {
        hub.registry.detach(ep.as_str(), token);
    }
    drop(push_tx);
    track(-1);
}

async fn drive<H: Handler + Send + Sync + 'static>(
    mut socket: WebSocket,
    ep: EpId,
    h: Arc<H>,
    push_rx: mpsc::Receiver<EpPush>,
) {
    let (in_tx, in_rx) = mpsc::channel::<String>(QUEUE);
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(QUEUE);
    let session = tokio::spawn(Session::new(ep, h, push_rx).run(in_rx, out_tx));
    let mut closing: Option<tokio::time::Instant> = None;
    loop {
        let grace = async {
            match closing {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = grace => break,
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
                let mut last = false;
                let msg = match out {
                    Some(Out::Reply(r)) => {
                        last = closing.is_some() && r.msg == EpReply::StatusOk;
                        text_of(&r)
                    }
                    Some(Out::Push(p)) => {
                        if matches!(p.msg, EpPush::Suspend { .. }) {
                            closing = Some(tokio::time::Instant::now() + SUSPEND_GRACE);
                        }
                        text_of(&p)
                    }
                    None => break,
                };
                let Some(msg) = msg else { continue };
                if socket.send(msg).await.is_err() || last {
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

    const CLOSE_WAIT: Duration = Duration::from_secs(6);
    const WAIT: Duration = Duration::from_secs(2);
    const PING: &str = r#"{"v":1,"t":"ping","id":"a1","ts":1,"b":{"tunnels":0,"policy_ver":7}}"#;

    struct Echo;

    impl Handler for Echo {
        async fn tenant_of(&self, _ep: &EpId) -> Option<String> {
            Some("T1".into())
        }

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
        serve_with(h, who, Registry::default()).await
    }

    async fn serve_with(h: Arc<Echo>, who: Option<&str>, registry: Registry) -> SocketAddr {
        let peer = Peer(who.map(EpId::new));
        let app = ep_router_with(h, registry).layer(Extension(peer));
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

    async fn held(r: &Registry, ep: &str) {
        for _ in 0..100 {
            if r.holds(ep) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("session not registered");
    }

    async fn ended(c: &mut Client) -> bool {
        loop {
            match tokio::time::timeout(CLOSE_WAIT, c.next()).await {
                Err(_) => return false,
                Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Wire::Close(_)))) => return true,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    #[tokio::test]
    async fn pushed() {
        let reg = Registry::default();
        let addr = serve_with(Arc::new(Echo), Some("ep-1"), reg.clone()).await;
        let mut c = dial(addr).await.unwrap();
        held(&reg, "ep-1").await;
        assert_eq!(
            reg.push_tenant("T1", &EpPush::PolicyUpdate { ver: 8 }).sent,
            1
        );
        let got = next_text(&mut c).await;
        assert!(got.contains(r#""t":"policy.update""#), "{got}");
        assert!(got.contains(r#""ver":8"#), "{got}");
    }

    #[tokio::test]
    async fn dropped() {
        let reg = Registry::default();
        let addr = serve_with(Arc::new(Echo), Some("ep-1"), reg.clone()).await;
        let c = dial(addr).await.unwrap();
        held(&reg, "ep-1").await;
        drop(c);
        for _ in 0..100 {
            if !reg.holds("ep-1") {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("session stayed registered");
    }

    #[tokio::test]
    async fn cut_after_ack() {
        let reg = Registry::default();
        let addr = serve_with(Arc::new(Echo), Some("ep-1"), reg.clone()).await;
        let mut c = dial(addr).await.unwrap();
        held(&reg, "ep-1").await;
        assert!(reg.push_ep("ep-1", EpPush::Suspend { reason: "x".into() }));
        assert!(next_text(&mut c).await.contains(r#""t":"suspend""#));
        let ack = r#"{"v":1,"t":"suspend.ack","id":"s1","ts":1}"#;
        c.send(Wire::Text(ack.into())).await.unwrap();
        assert!(next_text(&mut c).await.contains(r#""id":"s1""#));
        assert!(ended(&mut c).await);
    }

    #[tokio::test]
    async fn cut_without_ack() {
        let reg = Registry::default();
        let addr = serve_with(Arc::new(Echo), Some("ep-1"), reg.clone()).await;
        let mut c = dial(addr).await.unwrap();
        held(&reg, "ep-1").await;
        reg.push_ep("ep-1", EpPush::Suspend { reason: "x".into() });
        assert!(next_text(&mut c).await.contains(r#""t":"suspend""#));
        assert!(ended(&mut c).await);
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

    async fn post(addr: SocketAddr, body: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {CALL_PATH} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        tokio::time::timeout(WAIT, tcp.read_to_string(&mut raw))
            .await
            .unwrap()
            .unwrap();
        let code = raw.split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
        (code, body)
    }

    #[tokio::test]
    async fn call_answers() {
        let addr = serve(Arc::new(Echo), Some("ep-7")).await;
        let (code, body) = post(addr, &ping_with("z9")).await;
        assert_eq!(code, 200);
        assert!(body.contains("\"id\":\"z9\""));
        assert!(body.contains("pong"));
        assert!(body.contains("\"policy_ver\":7"));
    }

    #[tokio::test]
    async fn call_needs_cert() {
        let addr = serve(Arc::new(Echo), None).await;
        let (code, _) = post(addr, &ping_with("z9")).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED.as_u16());
    }

    #[tokio::test]
    async fn call_bad_body() {
        let addr = serve(Arc::new(Echo), Some("ep-7")).await;
        let (code, _) = post(addr, "not json").await;
        assert_eq!(code, StatusCode::BAD_REQUEST.as_u16());
    }
}
