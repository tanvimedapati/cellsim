use crate::source::{KeySource, CELL_ROLE, EP_ROLE};
use crate::wrap::KeyWrapper;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{KeysetReply, KeysetReq};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const MAX_KEYS_PER_SET: u32 = 64;
const SET_ID_BYTES: usize = 8;

pub struct App<S> {
    pub source: S,
    pub clock: fn() -> u64,
}

pub enum Failure {
    Bad(&'static str),
    Internal(String),
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Failure::Bad(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Failure::Internal(msg) => {
                let body = ErrorReply {
                    code: ErrorCode::UpstreamUnavailable,
                    msg,
                    retry_after_s: None,
                };
                (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
            }
        }
    }
}

pub fn router<S: KeySource + Send + Sync + 'static>(app: Arc<App<S>>) -> Router {
    Router::new()
        .route("/eki/v1/keysets", post(keysets::<S>))
        .with_state(app)
}

fn stamp(s: u64) -> Result<String, Failure> {
    let secs = i64::try_from(s).map_err(|e| Failure::Internal(e.to_string()))?;
    let t =
        OffsetDateTime::from_unix_timestamp(secs).map_err(|e| Failure::Internal(e.to_string()))?;
    t.format(&Rfc3339)
        .map_err(|e| Failure::Internal(e.to_string()))
}

async fn keysets<S: KeySource + Send + Sync + 'static>(
    State(a): State<Arc<App<S>>>,
    Json(q): Json<KeysetReq>,
) -> Result<Json<KeysetReply>, Failure> {
    if q.count == 0 || q.count > MAX_KEYS_PER_SET {
        return Err(Failure::Bad("count out of range"));
    }
    if q.ttl_s == 0 {
        return Err(Failure::Bad("ttl_s must be above zero"));
    }
    let now = (a.clock)();
    let mut raw = [0u8; SET_ID_BYTES];
    getrandom::getrandom(&mut raw).map_err(|e| Failure::Internal(e.to_string()))?;
    let set_id = format!("s-{}", hex::encode(raw));
    let keys = a.source.keys(&q.ep_id, &set_id, q.count);
    let cell = KeyWrapper::new(a.source.kek(CELL_ROLE, &q.cell)).wrap(&keys);
    let ep = KeyWrapper::new(a.source.kek(EP_ROLE, &q.ep_id)).wrap(&keys);
    Ok(Json(KeysetReply {
        set_id,
        ttl_s: q.ttl_s,
        generated_at: stamp(now)?,
        expires_at: stamp(now + q.ttl_s)?,
        keys_wrapped_cell: hex::encode(cell),
        keys_wrapped_ep: hex::encode(ep),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SeedSource;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const NOW: u64 = 1_800_000_000;
    const TTL: u64 = 1500;
    const COUNT: u32 = 5;
    const CELL: &str = "cell-1";
    const EP: &str = "ep-0001";
    const SEED: &[u8] = b"test-seed";

    fn clock() -> u64 {
        NOW
    }

    fn app() -> Router {
        let source = SeedSource::new(SEED);
        router(Arc::new(App { source, clock }))
    }

    fn query(count: u32, ttl_s: u64) -> Vec<u8> {
        let q = KeysetReq {
            cell: CELL.into(),
            tenant: "T1".into(),
            ep_id: EP.into(),
            count,
            ttl_s,
        };
        serde_json::to_vec(&q).unwrap()
    }

    async fn call(app: &Router, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let req = Request::post("/eki/v1/keysets")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, bytes.to_vec())
    }

    async fn reply(app: &Router) -> KeysetReply {
        let (s, b) = call(app, query(COUNT, TTL)).await;
        assert_eq!(s, StatusCode::OK);
        serde_json::from_slice(&b).unwrap()
    }

    fn open(wrapped: &str, role: &str, id: &str) -> Option<Vec<[u8; 32]>> {
        let kek = SeedSource::new(SEED).kek(role, id);
        KeyWrapper::new(kek).unwrap(&hex::decode(wrapped).unwrap())
    }

    #[tokio::test]
    async fn both() {
        let r = reply(&app()).await;
        let cell = open(&r.keys_wrapped_cell, CELL_ROLE, CELL).unwrap();
        let ep = open(&r.keys_wrapped_ep, EP_ROLE, EP).unwrap();
        assert_eq!(cell.len(), COUNT as usize);
        assert_eq!(cell, ep);
    }

    #[tokio::test]
    async fn derived() {
        let r = reply(&app()).await;
        let want = SeedSource::new(SEED).keys(EP, &r.set_id, COUNT);
        assert_eq!(open(&r.keys_wrapped_ep, EP_ROLE, EP).unwrap(), want);
    }

    #[tokio::test]
    async fn apart() {
        let r = reply(&app()).await;
        assert_ne!(r.keys_wrapped_cell, r.keys_wrapped_ep);
    }

    #[tokio::test]
    async fn other_ep() {
        let r = reply(&app()).await;
        assert!(open(&r.keys_wrapped_ep, EP_ROLE, "ep-0002").is_none());
        assert!(open(&r.keys_wrapped_ep, CELL_ROLE, EP).is_none());
    }

    #[tokio::test]
    async fn window() {
        let r = reply(&app()).await;
        let at = |s: &str| OffsetDateTime::parse(s, &Rfc3339).unwrap().unix_timestamp();
        assert_eq!(at(&r.generated_at), NOW as i64);
        assert_eq!(at(&r.expires_at), (NOW + TTL) as i64);
        assert_eq!(r.ttl_s, TTL);
    }

    #[tokio::test]
    async fn utc() {
        let r = reply(&app()).await;
        assert_eq!(r.generated_at, "2027-01-15T08:00:00Z");
        assert!(r.expires_at.ends_with('Z'));
    }

    #[tokio::test]
    async fn unique() {
        let a = app();
        let (one, two) = (reply(&a).await, reply(&a).await);
        assert_ne!(one.set_id, two.set_id);
        assert_ne!(one.keys_wrapped_ep, two.keys_wrapped_ep);
    }

    #[tokio::test]
    async fn zero() {
        let (s, _) = call(&app(), query(0, TTL)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(&app(), query(COUNT, 0)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn big() {
        let (s, _) = call(&app(), query(MAX_KEYS_PER_SET + 1, TTL)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(&app(), query(MAX_KEYS_PER_SET, TTL)).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn junk() {
        let (s, _) = call(&app(), b"{".to_vec()).await;
        assert!(s.is_client_error());
    }
}
