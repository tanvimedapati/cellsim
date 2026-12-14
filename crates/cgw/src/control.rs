use crate::bus::Bus;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::client::HttpClient;
use common::metrics::{Dir, Meter, DUPLICATE, ERROR, OK};
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{
    ControlAck, ControlEvent, ControlKind, ControlMsg, PolicyChangedNotice, CELL_CONTROL,
    CONTROL_CHANNEL, CPOL_CHANGED,
};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

const CONTROL: &str = "control";
const FORWARD: &str = "gw.policy";

pub struct Receiver<B> {
    cpol: HttpClient,
    bus: B,
    last_seq: Mutex<u64>,
    clock: fn() -> u64,
    meter: Meter,
}

pub struct Refusal(pub ErrorReply);

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let status = match self.0.code {
            ErrorCode::UpstreamUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(self.0)).into_response()
    }
}

fn refuse(code: ErrorCode, why: impl ToString) -> Refusal {
    Refusal(ErrorReply::new(code, why.to_string()))
}

impl<B: Bus> Receiver<B> {
    pub fn new(cpol: HttpClient, bus: B, clock: fn() -> u64) -> Self {
        Self {
            cpol,
            bus,
            last_seq: Mutex::new(0),
            clock,
            meter: Meter::new(crate::MODULE),
        }
    }

    pub async fn apply(&self, msg: ControlMsg) -> Result<ControlAck, Refusal> {
        let started = Instant::now();
        self.meter.request(CONTROL, Dir::In, OK);
        let mut last = self.last_seq.lock().await;
        if msg.seq <= *last {
            self.meter.request(CONTROL, Dir::Reply, DUPLICATE);
            return Ok(self.ack(msg.seq));
        }
        let done = self.dispatch(&msg).await;
        let result = if done.is_ok() { OK } else { ERROR };
        self.meter.request(CONTROL, Dir::Reply, result);
        self.meter.timed(CONTROL, started.elapsed());
        done?;
        *last = msg.seq;
        Ok(self.ack(msg.seq))
    }

    fn ack(&self, seq: u64) -> ControlAck {
        ControlAck {
            ack: seq,
            applied_at: (self.clock)(),
        }
    }

    async fn dispatch(&self, msg: &ControlMsg) -> Result<(), Refusal> {
        match msg.kind {
            ControlKind::PolicyChanged => self.policy_changed(msg).await,
            _ => self.announce(msg).await,
        }
    }

    async fn announce(&self, msg: &ControlMsg) -> Result<(), Refusal> {
        let event = ControlEvent {
            kind: msg.kind,
            tenant: msg.tenant.clone(),
            ep_id: msg.ep_id.clone(),
        };
        let payload =
            serde_json::to_string(&event).map_err(|e| refuse(ErrorCode::Overloaded, e))?;
        self.bus
            .publish(CONTROL_CHANNEL, &payload)
            .await
            .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))
    }

    async fn policy_changed(&self, msg: &ControlMsg) -> Result<(), Refusal> {
        let ver = msg
            .ver
            .ok_or_else(|| refuse(ErrorCode::PolicyStale, "policy_changed needs a version"))?;
        let notice = PolicyChangedNotice {
            tenant: msg.tenant.clone(),
            ver,
        };
        let body = serde_json::to_vec(&notice).map_err(|e| refuse(ErrorCode::Overloaded, e))?;
        self.meter.request(FORWARD, Dir::Fwd, OK);
        let raw = self
            .cpol
            .post(CPOL_CHANGED, body)
            .await
            .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e))?;
        let ok = raw.status == StatusCode::OK.as_u16();
        self.meter
            .request(FORWARD, Dir::FwdReply, if ok { OK } else { ERROR });
        if ok {
            return Ok(());
        }
        let code = if raw.status >= StatusCode::INTERNAL_SERVER_ERROR.as_u16() {
            ErrorCode::UpstreamUnavailable
        } else {
            ErrorCode::PolicyStale
        };
        Err(refuse(
            code,
            format!("policy service answered {}", raw.status),
        ))
    }
}

async fn control<B: Bus + 'static>(
    State(r): State<Arc<Receiver<B>>>,
    Json(msg): Json<ControlMsg>,
) -> Result<Json<ControlAck>, Refusal> {
    Ok(Json(r.apply(msg).await?))
}

pub fn router<B: Bus + 'static>(receiver: Arc<Receiver<B>>) -> Router {
    Router::new()
        .route(CELL_CONTROL, post(control::<B>))
        .with_state(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::BusError;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Mutex as Std;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(2);
    const NOW: u64 = 1_800_000_000;

    #[derive(Default)]
    struct Mem {
        sent: Std<Vec<(String, String)>>,
    }

    impl Bus for Arc<Mem> {
        async fn store(&self, _key: &str, _value: &str) -> Result<(), BusError> {
            Ok(())
        }

        async fn publish(&self, channel: &str, payload: &str) -> Result<(), BusError> {
            self.sent
                .lock()
                .unwrap()
                .push((channel.into(), payload.into()));
            Ok(())
        }
    }

    #[derive(Default)]
    struct Cpol {
        got: Std<Vec<PolicyChangedNotice>>,
        answer: AtomicU16,
    }

    fn clock() -> u64 {
        NOW
    }

    async fn fake_cpol() -> (SocketAddr, Arc<Cpol>) {
        let state = Arc::new(Cpol::default());
        state.answer.store(200, Ordering::Relaxed);
        let s = state.clone();
        let app = Router::new().route(
            CPOL_CHANGED,
            post(move |Json(n): Json<PolicyChangedNotice>| {
                let s = s.clone();
                async move {
                    s.got.lock().unwrap().push(n);
                    StatusCode::from_u16(s.answer.load(Ordering::Relaxed)).unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr, state)
    }

    fn receiver(addr: SocketAddr) -> (Receiver<Arc<Mem>>, Arc<Mem>) {
        let mem = Arc::new(Mem::default());
        let cpol = HttpClient::plain(addr, WAIT);
        (Receiver::new(cpol, mem.clone(), clock), mem)
    }

    fn msg(seq: u64, kind: ControlKind, ver: Option<u64>) -> ControlMsg {
        ControlMsg {
            seq,
            kind,
            tenant: "T1".into(),
            ep_id: matches!(kind, ControlKind::Suspend | ControlKind::Resume)
                .then(|| "ep-0001".to_string()),
            ver,
        }
    }

    #[tokio::test]
    async fn policy() {
        let (addr, cpol) = fake_cpol().await;
        let (r, mem) = receiver(addr);
        let ack = r
            .apply(msg(10, ControlKind::PolicyChanged, Some(4)))
            .await
            .ok()
            .unwrap();
        assert_eq!((ack.ack, ack.applied_at), (10, NOW));
        let got = cpol.got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].tenant.as_str(), got[0].ver), ("T1", 4));
        assert!(mem.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn repeat() {
        let (addr, cpol) = fake_cpol().await;
        let (r, mem) = receiver(addr);
        let m = msg(10, ControlKind::PolicyChanged, Some(4));
        assert!(r.apply(m.clone()).await.is_ok());
        assert!(r.apply(m).await.is_ok());
        assert!(r.apply(msg(9, ControlKind::Suspend, None)).await.is_ok());
        assert_eq!(cpol.got.lock().unwrap().len(), 1);
        assert!(mem.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refused() {
        let (addr, cpol) = fake_cpol().await;
        cpol.answer.store(400, Ordering::Relaxed);
        let (r, _mem) = receiver(addr);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, Some(4))).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::PolicyStale);
    }

    #[tokio::test]
    async fn busy() {
        let (addr, cpol) = fake_cpol().await;
        cpol.answer.store(503, Ordering::Relaxed);
        let (r, _mem) = receiver(addr);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, Some(4))).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::UpstreamUnavailable);
        cpol.answer.store(200, Ordering::Relaxed);
        assert!(r
            .apply(msg(10, ControlKind::PolicyChanged, Some(4)))
            .await
            .is_ok());
        assert_eq!(cpol.got.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn unversioned() {
        let (addr, cpol) = fake_cpol().await;
        let (r, _mem) = receiver(addr);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, None)).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::PolicyStale);
        assert!(cpol.got.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn down() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let (r, _mem) = receiver(addr);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, Some(2))).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::UpstreamUnavailable);
    }

    #[tokio::test]
    async fn suspend() {
        let (addr, _cpol) = fake_cpol().await;
        let (r, mem) = receiver(addr);
        assert!(r.apply(msg(1, ControlKind::Suspend, None)).await.is_ok());
        assert!(r.apply(msg(2, ControlKind::Resume, None)).await.is_ok());
        let sent = mem.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, "ctl");
        let first: ControlEvent = serde_json::from_str(&sent[0].1).unwrap();
        assert_eq!(first.kind, ControlKind::Suspend);
        assert_eq!(first.ep_id.as_deref(), Some("ep-0001"));
        let second: ControlEvent = serde_json::from_str(&sent[1].1).unwrap();
        assert_eq!(second.kind, ControlKind::Resume);
    }

    #[tokio::test]
    async fn route() {
        let (addr, _cpol) = fake_cpol().await;
        let (r, mem) = receiver(addr);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let app = router(Arc::new(r));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = HttpClient::plain(at, WAIT);
        let ack: ControlAck = http
            .call(CELL_CONTROL, &msg(3, ControlKind::Suspend, None))
            .await
            .ok()
            .unwrap();
        assert_eq!(ack.ack, 3);
        assert_eq!(mem.sent.lock().unwrap().len(), 1);
        let raw = http.post(CELL_CONTROL, b"{".to_vec()).await.unwrap();
        assert!(raw.status >= 400 && raw.status < 500);
        let bad = msg(4, ControlKind::PolicyChanged, None);
        let out: Result<ControlAck, _> = http.call(CELL_CONTROL, &bad).await;
        assert!(out.is_err());
    }
}
