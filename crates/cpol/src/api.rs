use crate::engine::{decide, Ctx};
use crate::notify::Notify;
use crate::store::BundleStore;
use crate::sync::BundleSync;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use common::metrics::{Dir, Meter, ERROR, OK};
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::{DecideCall, Decision};
use proto::regional::{PolicyChangedNotice, CPOL_BUNDLE, CPOL_CHANGED, CPOL_DECIDE};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Instant;

const DECIDE: &str = "decide";
const BUNDLE: &str = "bundle";
const CHANGED: &str = "changed";
const NO_VERSION: u64 = 0;

pub struct Api<N> {
    store: Arc<BundleStore>,
    sync: Arc<BundleSync<N>>,
    clock: fn() -> u64,
    meter: Meter,
}

impl<N> Api<N> {
    pub fn new(store: Arc<BundleStore>, sync: Arc<BundleSync<N>>, clock: fn() -> u64) -> Self {
        Self {
            store,
            sync,
            clock,
            meter: Meter::new(crate::MODULE),
        }
    }
}

struct Refusal(ErrorReply);

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let status = match self.0.code {
            ErrorCode::UpstreamUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(self.0)).into_response()
    }
}

#[derive(Deserialize)]
struct Have {
    have: Option<u64>,
}

async fn decide_route<N: Notify + 'static>(
    State(api): State<Arc<Api<N>>>,
    Json(call): Json<DecideCall>,
) -> Json<Decision> {
    let started = Instant::now();
    api.meter.request(DECIDE, Dir::In, OK);
    let verdict = match api.store.get(&call.req.tenant) {
        None => Decision::deny(ErrorCode::PolicyStale, NO_VERSION),
        Some(held) => {
            let f = &call.facts;
            let peer = call
                .req
                .peer_tenant
                .as_deref()
                .filter(|t| *t != call.req.tenant)
                .and_then(|t| api.store.get(t));
            let ctx = Ctx {
                now_s: (api.clock)(),
                enrolled: f.enrolled,
                status: f.status,
                failures: f.failures,
                sets_in_ttl: f.sets_in_ttl,
                old_set_used_up: f.old_set_used_up,
                csr_matches: f.csr_matches,
                offline_s: f.offline_s,
                peer_bundle: peer.as_ref().map(|h| &h.bundle),
            };
            decide(&held.bundle, &call.req, &ctx)
        }
    };
    api.meter.request(DECIDE, Dir::Reply, OK);
    api.meter.timed(DECIDE, started.elapsed());
    Json(verdict)
}

async fn bundle_route<N: Notify + 'static>(
    State(api): State<Arc<Api<N>>>,
    Path(tenant): Path<String>,
    Query(q): Query<Have>,
) -> Response {
    api.meter.request(BUNDLE, Dir::In, OK);
    let Some(held) = api.store.get(&tenant) else {
        api.meter.request(BUNDLE, Dir::Reply, ERROR);
        return StatusCode::NOT_FOUND.into_response();
    };
    api.meter.request(BUNDLE, Dir::Reply, OK);
    if q.have.is_some_and(|v| v >= held.signed.ver) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    Json(held.signed.clone()).into_response()
}

async fn changed_route<N: Notify + 'static>(
    State(api): State<Arc<Api<N>>>,
    Json(n): Json<PolicyChangedNotice>,
) -> Result<StatusCode, Refusal> {
    api.meter.request(CHANGED, Dir::In, OK);
    let done = api.sync.pull(&n.tenant, n.ver).await;
    api.meter
        .request(CHANGED, Dir::Reply, if done.is_ok() { OK } else { ERROR });
    done.map(|_| StatusCode::OK).map_err(Refusal)
}

pub fn router<N: Notify + 'static>(api: Arc<Api<N>>) -> Router {
    Router::new()
        .route(CPOL_DECIDE, post(decide_route::<N>))
        .route(&format!("{CPOL_BUNDLE}/{{tenant}}"), get(bundle_route::<N>))
        .route(CPOL_CHANGED, post(changed_route::<N>))
        .with_state(api)
}
