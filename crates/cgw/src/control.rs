use crate::bus::Bus;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::client::HttpClient;
use common::metrics::{Dir, Meter, DUPLICATE, ERROR, OK};
use common::sign::verify;
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::{PolicyBundle, SignedBundle};
use proto::regional::{
    ControlAck, ControlEvent, ControlKind, ControlMsg, PolicyNotice, BUNDLE_KEY_PREFIX,
    CELL_CONTROL, CONTROL_CHANNEL, POLICY_CHANNEL_PREFIX, RCP_POLICY,
};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

const CONTROL: &str = "control";
const FETCH: &str = "gw.policy";

pub struct Receiver<B> {
    rcp: HttpClient,
    bus: B,
    public_hex: String,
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
    pub fn new(rcp: HttpClient, bus: B, public_hex: String, clock: fn() -> u64) -> Self {
        Self {
            rcp,
            bus,
            public_hex,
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

    async fn fetch(&self, tenant: &str) -> Result<SignedBundle, Refusal> {
        self.meter.request(FETCH, Dir::Fwd, OK);
        let path = format!("{RCP_POLICY}/{tenant}");
        let raw = self
            .rcp
            .get(&path)
            .await
            .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e))?;
        let ok = raw.status == StatusCode::OK.as_u16();
        self.meter
            .request(FETCH, Dir::FwdReply, if ok { OK } else { ERROR });
        if !ok {
            return Err(refuse(
                ErrorCode::UpstreamUnavailable,
                format!("policy fetch answered {}", raw.status),
            ));
        }
        serde_json::from_slice(&raw.body).map_err(|e| refuse(ErrorCode::PolicyStale, e))
    }

    fn check(&self, tenant: &str, want: u64, signed: &SignedBundle) -> Result<(), Refusal> {
        if !verify(&self.public_hex, &signed.body, &signed.sig) {
            return Err(refuse(ErrorCode::PolicyStale, "bundle signature is bad"));
        }
        let body: PolicyBundle =
            serde_json::from_str(&signed.body).map_err(|e| refuse(ErrorCode::PolicyStale, e))?;
        if body.tenant != tenant || body.ver != signed.ver {
            return Err(refuse(ErrorCode::PolicyStale, "bundle does not match"));
        }
        if signed.ver < want {
            return Err(refuse(
                ErrorCode::PolicyStale,
                "bundle is older than announced",
            ));
        }
        Ok(())
    }

    async fn policy_changed(&self, msg: &ControlMsg) -> Result<(), Refusal> {
        let want = msg
            .ver
            .ok_or_else(|| refuse(ErrorCode::PolicyStale, "policy_changed needs a version"))?;
        let signed = self.fetch(&msg.tenant).await?;
        self.check(&msg.tenant, want, &signed)?;
        let text = serde_json::to_string(&signed).map_err(|e| refuse(ErrorCode::Overloaded, e))?;
        let down = |e: crate::bus::BusError| refuse(ErrorCode::UpstreamUnavailable, e.0);
        let key = format!("{BUNDLE_KEY_PREFIX}{}", msg.tenant);
        self.bus.store(&key, &text).await.map_err(down)?;
        let notice = serde_json::to_string(&PolicyNotice { ver: signed.ver })
            .map_err(|e| refuse(ErrorCode::Overloaded, e))?;
        let channel = format!("{POLICY_CHANNEL_PREFIX}{}", msg.tenant);
        self.bus.publish(&channel, &notice).await.map_err(down)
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
    use common::sign::{public_hex, Seed};
    use proto::admin::PolicyChange;
    use rcp_stub::api::{router as rcp_router, App};
    use rcp_stub::ca::TestCa;
    use rcp_stub::control::NullControl;
    use rcp_stub::policy::PolicyAuthor;
    use rcp_stub::registrar::Registrar;
    use std::net::SocketAddr;
    use std::sync::Mutex as Std;
    use std::time::Duration;

    const LAB: &str = include_str!("../../../config/lab-1k.toml");
    const SEED: Seed = [5; 32];
    const OTHER: Seed = [6; 32];
    const WAIT: Duration = Duration::from_secs(2);
    const NOW: u64 = 1_800_000_000;

    #[derive(Default)]
    struct Mem {
        stored: Std<Vec<(String, String)>>,
        sent: Std<Vec<(String, String)>>,
    }

    impl Bus for Arc<Mem> {
        async fn store(&self, key: &str, value: &str) -> Result<(), BusError> {
            self.stored.lock().unwrap().push((key.into(), value.into()));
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

    fn clock() -> u64 {
        NOW
    }

    fn template() -> PolicyBundle {
        let cfg = common::config::Settings::parse(LAB, "lab-1k").unwrap();
        common::policy::from_settings(&cfg, "", 1)
    }

    async fn regional() -> (SocketAddr, Arc<App<NullControl>>) {
        let ca = TestCa::new("t", 3600).unwrap();
        let app = Arc::new(App {
            reg: Registrar::new(ca, NullControl, 0),
            author: PolicyAuthor::new(SEED, template()),
            clock,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = rcp_router(app.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, app)
    }

    fn receiver(addr: SocketAddr, key: &Seed) -> (Receiver<Arc<Mem>>, Arc<Mem>) {
        let mem = Arc::new(Mem::default());
        let rcp = HttpClient::plain(addr, WAIT);
        (Receiver::new(rcp, mem.clone(), public_hex(key), clock), mem)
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

    fn change(app: &App<NullControl>) -> u64 {
        app.author.change("T1", PolicyChange::default(), NOW).ver
    }

    #[tokio::test]
    async fn policy() {
        let (addr, app) = regional().await;
        let ver = change(&app);
        let (r, mem) = receiver(addr, &SEED);
        let ack = r
            .apply(msg(10, ControlKind::PolicyChanged, Some(ver)))
            .await
            .ok()
            .unwrap();
        assert_eq!((ack.ack, ack.applied_at), (10, NOW));
        let stored = mem.stored.lock().unwrap();
        assert_eq!(stored[0].0, "bundle:T1");
        let signed: SignedBundle = serde_json::from_str(&stored[0].1).unwrap();
        assert_eq!(signed.ver, ver);
        let sent = mem.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "policy:T1");
        let notice: PolicyNotice = serde_json::from_str(&sent[0].1).unwrap();
        assert_eq!(notice.ver, ver);
    }

    #[tokio::test]
    async fn repeat() {
        let (addr, app) = regional().await;
        let ver = change(&app);
        let (r, mem) = receiver(addr, &SEED);
        let m = msg(10, ControlKind::PolicyChanged, Some(ver));
        assert!(r.apply(m.clone()).await.is_ok());
        assert!(r.apply(m).await.is_ok());
        assert!(r.apply(msg(9, ControlKind::Suspend, None)).await.is_ok());
        assert_eq!(mem.sent.lock().unwrap().len(), 1);
        assert_eq!(mem.stored.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn forged() {
        let (addr, app) = regional().await;
        let ver = change(&app);
        let (r, mem) = receiver(addr, &OTHER);
        let out = r
            .apply(msg(10, ControlKind::PolicyChanged, Some(ver)))
            .await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::PolicyStale);
        assert!(mem.stored.lock().unwrap().is_empty());
        assert!(mem.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stale() {
        let (addr, _app) = regional().await;
        let (r, mem) = receiver(addr, &SEED);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, Some(50))).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::PolicyStale);
        assert!(mem.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unversioned() {
        let (addr, _app) = regional().await;
        let (r, _mem) = receiver(addr, &SEED);
        let out = r.apply(msg(10, ControlKind::PolicyChanged, None)).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::PolicyStale);
    }

    #[tokio::test]
    async fn down() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let (r, mem) = receiver(addr, &SEED);
        let m = msg(10, ControlKind::PolicyChanged, Some(2));
        let out = r.apply(m.clone()).await;
        assert_eq!(out.err().unwrap().0.code, ErrorCode::UpstreamUnavailable);
        assert!(mem.sent.lock().unwrap().is_empty());
        let (addr, app) = regional().await;
        let ver = change(&app);
        let (r, _) = receiver(addr, &SEED);
        assert!(r
            .apply(msg(10, ControlKind::PolicyChanged, Some(ver)))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn suspend() {
        let (addr, _app) = regional().await;
        let (r, mem) = receiver(addr, &SEED);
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
        let (addr, _app) = regional().await;
        let (r, mem) = receiver(addr, &SEED);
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
