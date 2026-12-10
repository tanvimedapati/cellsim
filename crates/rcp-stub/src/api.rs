use crate::control::Control;
use crate::registrar::{RegError, Registrar};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use proto::admin::{TokenReply, TokenReq};
use proto::ep::RegisterReply;
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::RegisterReq;
use std::sync::Arc;

pub struct App<C> {
    pub reg: Registrar<C>,
    pub clock: fn() -> u64,
}

pub struct Failure(ErrorCode, String);

pub fn status_of(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::TokenInvalid => StatusCode::UNAUTHORIZED,
        ErrorCode::TokenUsed => StatusCode::CONFLICT,
        ErrorCode::TokenExpired => StatusCode::GONE,
        ErrorCode::UpstreamUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let body = ErrorReply {
            code: self.0,
            msg: self.1,
            retry_after_s: None,
        };
        (status_of(self.0), Json(body)).into_response()
    }
}

impl From<RegError> for Failure {
    fn from(e: RegError) -> Self {
        Failure(e.code(), e.to_string())
    }
}

pub fn router<C: Control + 'static>(app: Arc<App<C>>) -> Router {
    Router::new()
        .route("/rcp/v1/tokens", post(tokens::<C>))
        .route("/rcp/v1/register", post(register::<C>))
        .with_state(app)
}

async fn tokens<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<TokenReq>,
) -> Result<Json<TokenReply>, Failure> {
    let made = a
        .reg
        .tokens()
        .make(&q.tenant, &q.group, q.count, q.ttl_s, (a.clock)());
    let tokens = made.map_err(|e| Failure(ErrorCode::UpstreamUnavailable, e.to_string()))?;
    Ok(Json(TokenReply { tokens }))
}

async fn register<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<RegisterReq>,
) -> Result<Json<RegisterReply>, Failure> {
    Ok(Json(a.reg.register(&q, (a.clock)())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::TestCa;
    use crate::control::NullControl;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use proto::ep::Device;
    use rcgen::{CertificateParams, KeyPair};
    use serde_json::Value;
    use tower::ServiceExt;

    const NOW: u64 = 1_800_000_000;
    const TTL: u64 = 60;
    const LIFE: u64 = 3600;
    const COUNT: u32 = 3;
    const CELL: &str = "cell-1";

    fn clock() -> u64 {
        NOW
    }

    fn app() -> Router {
        let ca = TestCa::new("test ca", LIFE).unwrap();
        let reg = Registrar::new(ca, NullControl, 0);
        router(Arc::new(App { reg, clock }))
    }

    async fn post_json(app: &Router, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let req = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn tokens(app: &Router, count: u32) -> Vec<String> {
        let q = TokenReq {
            tenant: "T1".into(),
            group: "finance".into(),
            count,
            ttl_s: TTL,
        };
        let (s, v) = post_json(app, "/rcp/v1/tokens", serde_json::to_vec(&q).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        serde_json::from_value::<TokenReply>(v).unwrap().tokens
    }

    fn csr() -> String {
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.serialize_request(&key).unwrap().pem().unwrap()
    }

    fn body(token: &str, csr: &str) -> Vec<u8> {
        let q = RegisterReq {
            cell: CELL.into(),
            token: token.into(),
            csr: csr.into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        };
        serde_json::to_vec(&q).unwrap()
    }

    #[tokio::test]
    async fn make() {
        assert_eq!(tokens(&app(), COUNT).await.len(), COUNT as usize);
    }

    #[tokio::test]
    async fn cert() {
        let a = app();
        let t = tokens(&a, 1).await;
        let (s, v) = post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["ep_id"], "ep-0001");
        assert_eq!(v["tenant"], "T1");
        assert!(v["client_cert"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        assert!(v["ca_chain"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        assert_eq!(v["cells"][0], CELL);
    }

    #[tokio::test]
    async fn reuse() {
        let a = app();
        let t = tokens(&a, 1).await;
        post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        let (s, v) = post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(v["code"], "token_used");
    }

    #[tokio::test]
    async fn unknown() {
        let (s, v) = post_json(&app(), "/rcp/v1/register", body("nope", &csr())).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(v["code"], "token_invalid");
    }

    #[tokio::test]
    async fn junk() {
        let a = app();
        let t = tokens(&a, 1).await;
        let (s, v) = post_json(&a, "/rcp/v1/register", body(&t[0], "not a csr")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["code"], "csr_mismatch");
    }

    #[tokio::test]
    async fn bad_json() {
        let (s, _) = post_json(&app(), "/rcp/v1/register", b"{".to_vec()).await;
        assert!(s.is_client_error());
    }

    #[test]
    fn statuses() {
        assert_eq!(status_of(ErrorCode::TokenExpired), StatusCode::GONE);
        assert_eq!(
            status_of(ErrorCode::UpstreamUnavailable),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
