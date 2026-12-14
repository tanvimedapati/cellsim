use common::client::HttpClient;
use common::metrics::{Dir, Meter, ERROR, OK};
use cpol::engine::{decide, Ctx};
use proto::error::ErrorCode;
use proto::policy::{DecideCall, DecideReq, Decision, Facts, PolicyBundle};
use proto::regional::CPOL_DECIDE;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const DECIDE: &str = "decide";
const HTTP_OK: u16 = 200;

pub struct Remote {
    http: HttpClient,
    fallback_s: u64,
    last_ok: AtomicU64,
    clock: fn() -> u64,
    meter: Meter,
}

pub enum Policy {
    Local,
    Remote(Remote),
}

impl Policy {
    pub fn remote(http: HttpClient, fallback_s: u64, clock: fn() -> u64) -> Self {
        Self::Remote(Remote {
            http,
            fallback_s,
            last_ok: AtomicU64::new(clock()),
            clock,
            meter: Meter::new(crate::session::MODULE),
        })
    }

    pub async fn decide(&self, bundle: &PolicyBundle, req: &DecideReq, ctx: &Ctx<'_>) -> Decision {
        match self {
            Self::Local => decide(bundle, req, ctx),
            Self::Remote(r) => r.decide(bundle, req, ctx).await,
        }
    }
}

fn facts(ctx: &Ctx) -> Facts {
    Facts {
        enrolled: ctx.enrolled,
        status: ctx.status,
        failures: ctx.failures,
        sets_in_ttl: ctx.sets_in_ttl,
        old_set_used_up: ctx.old_set_used_up,
        csr_matches: ctx.csr_matches,
        offline_s: ctx.offline_s,
    }
}

impl Remote {
    async fn ask(&self, call: &DecideCall) -> Option<Decision> {
        let body = serde_json::to_vec(call).ok()?;
        let raw = self.http.post(CPOL_DECIDE, body).await.ok()?;
        if raw.status != HTTP_OK {
            return None;
        }
        serde_json::from_slice(&raw.body).ok()
    }

    async fn decide(&self, bundle: &PolicyBundle, req: &DecideReq, ctx: &Ctx<'_>) -> Decision {
        let started = Instant::now();
        self.meter.request(DECIDE, Dir::Fwd, OK);
        let call = DecideCall {
            req: req.clone(),
            facts: facts(ctx),
        };
        let now = (self.clock)();
        let answer = self.ask(&call).await;
        self.meter.timed(DECIDE, started.elapsed());
        if let Some(d) = answer {
            self.meter.request(DECIDE, Dir::FwdReply, OK);
            self.last_ok.store(now, Ordering::Relaxed);
            return d;
        }
        self.meter.request(DECIDE, Dir::FwdReply, ERROR);
        let silent = now.saturating_sub(self.last_ok.load(Ordering::Relaxed));
        if silent <= self.fallback_s {
            decide(bundle, req, ctx)
        } else {
            Decision::deny(ErrorCode::UpstreamUnavailable, bundle.ver)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};
    use proto::admin::EndpointStatus;
    use proto::policy::Action;
    use std::net::SocketAddr;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(2);
    const FALLBACK: u64 = 30;
    const START: u64 = 1_000;
    static NOW: AtomicU64 = AtomicU64::new(START);
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn clock() -> u64 {
        NOW.load(Ordering::Relaxed)
    }

    fn bundle() -> PolicyBundle {
        crate::bundles::tests::sample("T1", 1)
    }

    fn req() -> DecideReq {
        DecideReq {
            tenant: "T1".into(),
            ep_id: "ep-0001".into(),
            action: Action::Auth,
            peer_ep: None,
            peer_tenant: None,
        }
    }

    fn ctx(status: EndpointStatus) -> Ctx<'static> {
        Ctx {
            now_s: START,
            enrolled: true,
            status,
            failures: 0,
            sets_in_ttl: 0,
            old_set_used_up: true,
            csr_matches: true,
            offline_s: 0,
            peer_bundle: None,
        }
    }

    async fn fake(answer: Decision) -> SocketAddr {
        let app = Router::new().route(
            CPOL_DECIDE,
            post(move |Json(_c): Json<DecideCall>| {
                let a = answer.clone();
                async move { Json(a) }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        addr
    }

    async fn dead() -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    }

    fn policy(addr: SocketAddr) -> Policy {
        NOW.store(START, Ordering::Relaxed);
        Policy::remote(HttpClient::plain(addr, WAIT), FALLBACK, clock)
    }

    #[tokio::test]
    async fn local() {
        let d = Policy::Local
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Active))
            .await;
        assert!(d.allow);
    }

    #[tokio::test]
    async fn follows() {
        let _g = LOCK.lock().await;
        let addr = fake(Decision::deny(ErrorCode::PeerDenied, 9)).await;
        let d = policy(addr)
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Active))
            .await;
        assert_eq!(d.reason, Some(ErrorCode::PeerDenied));
        assert_eq!(d.policy_ver, 9);
    }

    #[tokio::test]
    async fn falls_back() {
        let _g = LOCK.lock().await;
        let p = policy(dead().await);
        let ok = p
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Active))
            .await;
        assert!(ok.allow);
        let no = p
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Suspended))
            .await;
        assert_eq!(no.reason, Some(ErrorCode::Suspended));
    }

    #[tokio::test]
    async fn gives_up() {
        let _g = LOCK.lock().await;
        let p = policy(dead().await);
        NOW.store(START + FALLBACK + 1, Ordering::Relaxed);
        let d = p
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Active))
            .await;
        assert!(!d.allow);
        assert_eq!(d.reason, Some(ErrorCode::UpstreamUnavailable));
    }

    #[tokio::test]
    async fn recovers() {
        let _g = LOCK.lock().await;
        let addr = fake(Decision::allow(2)).await;
        let p = policy(addr);
        NOW.store(START + FALLBACK + 100, Ordering::Relaxed);
        let d = p
            .decide(&bundle(), &req(), &ctx(EndpointStatus::Active))
            .await;
        assert!(d.allow);
        assert_eq!(d.policy_ver, 2);
    }
}
