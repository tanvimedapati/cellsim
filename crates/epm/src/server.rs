use crate::regional::RegionalClient;
use crate::register::RegisterHandler;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::metrics::{result_of, Dir, Meter};
use proto::ep::{RegisterReply, RegisterRequest};
use proto::error::{ErrorCode, ErrorReply};
use std::sync::Arc;
use std::time::Instant;

const REGISTER: &str = "register";

pub struct Failure(pub ErrorReply);

pub fn status_of(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::TokenInvalid => StatusCode::UNAUTHORIZED,
        ErrorCode::TokenUsed => StatusCode::CONFLICT,
        ErrorCode::TokenExpired => StatusCode::GONE,
        ErrorCode::CertRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::Overloaded => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::UpstreamUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (status_of(self.0.code), Json(self.0)).into_response()
    }
}

pub fn router<R: RegionalClient + Send + Sync + 'static>(reg: Arc<RegisterHandler<R>>) -> Router {
    Router::new()
        .route("/v1/register", post(register::<R>))
        .with_state(reg)
}

async fn register<R: RegionalClient + Send + Sync + 'static>(
    State(h): State<Arc<RegisterHandler<R>>>,
    Json(q): Json<RegisterRequest>,
) -> Result<Json<RegisterReply>, Failure> {
    let meter = Meter::new(crate::session::MODULE);
    meter.request(REGISTER, Dir::In, common::metrics::OK);
    let started = Instant::now();
    let out = h.register(q).await;
    meter.request(REGISTER, Dir::Reply, result_of(out.is_ok()));
    meter.timed(REGISTER, started.elapsed());
    out.map(Json).map_err(Failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use proto::ep::Device;
    use proto::regional::{KeysetReply, KeysetReq, RegisterReq};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const CELL: &str = "cell-1";

    struct Fake {
        reply: Result<RegisterReply, ErrorReply>,
        seen: Mutex<Vec<RegisterReq>>,
    }

    impl RegionalClient for Arc<Fake> {
        async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
            self.seen.lock().unwrap().push(req.clone());
            self.reply.clone()
        }

        async fn keyset(&self, _req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
            Err(ErrorReply::new(ErrorCode::UpstreamUnavailable, "unused"))
        }
    }

    fn good() -> RegisterReply {
        RegisterReply {
            ep_id: "ep-0001".into(),
            tenant: "T1".into(),
            client_cert: "CERT".into(),
            ca_chain: "CA".into(),
            cells: vec![CELL.into()],
            policy_ver: 3,
        }
    }

    fn body() -> Vec<u8> {
        let q = RegisterRequest {
            token: "tok".into(),
            csr: "CSR".into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        };
        serde_json::to_vec(&q).unwrap()
    }

    fn app(reply: Result<RegisterReply, ErrorReply>) -> (Router, Arc<Fake>) {
        let fake = Arc::new(Fake {
            reply,
            seen: Mutex::new(vec![]),
        });
        let h = Arc::new(RegisterHandler::new(fake.clone(), CELL));
        (router(h), fake)
    }

    async fn post_to(app: &Router, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let req = Request::post("/v1/register")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, bytes.to_vec())
    }

    #[tokio::test]
    async fn ok() {
        let (a, _) = app(Ok(good()));
        let (s, b) = post_to(&a, body()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<RegisterReply>(&b).unwrap(), good());
    }

    #[tokio::test]
    async fn counted() {
        common::metrics::testing::handle();
        let count = |dir: &str, result: &str| {
            common::metrics::testing::total(&[
                ("module", "epm"),
                ("type", "register"),
                ("dir", dir),
                ("result", result),
            ])
        };
        let (before_in, before_ok, before_err) = (
            count("in", "ok"),
            count("reply", "ok"),
            count("reply", "error"),
        );
        let (a, _) = app(Ok(good()));
        post_to(&a, body()).await;
        let err = ErrorReply::new(ErrorCode::TokenUsed, "used");
        let (a, _) = app(Err(err));
        post_to(&a, body()).await;
        assert!(count("in", "ok") >= before_in + 2);
        assert!(count("reply", "ok") > before_ok);
        assert!(count("reply", "error") > before_err);
    }

    #[tokio::test]
    async fn sent() {
        let (a, fake) = app(Ok(good()));
        post_to(&a, body()).await;
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].cell, CELL);
        assert_eq!(seen[0].token, "tok");
        assert_eq!(seen[0].csr, "CSR");
        assert_eq!(seen[0].device.host, "h");
    }

    #[tokio::test]
    async fn used() {
        let err = ErrorReply::new(ErrorCode::TokenUsed, "used");
        let (a, _) = app(Err(err.clone()));
        let (s, b) = post_to(&a, body()).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(serde_json::from_slice::<ErrorReply>(&b).unwrap(), err);
    }

    #[tokio::test]
    async fn down() {
        let err = ErrorReply::new(ErrorCode::UpstreamUnavailable, "down");
        let (a, _) = app(Err(err));
        let (s, _) = post_to(&a, body()).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn junk() {
        let (a, fake) = app(Ok(good()));
        let (s, _) = post_to(&a, b"{".to_vec()).await;
        assert!(s.is_client_error());
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn short() {
        let (a, fake) = app(Ok(good()));
        let (s, _) = post_to(&a, br#"{"token":"t"}"#.to_vec()).await;
        assert!(s.is_client_error());
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn other_path() {
        let (a, _) = app(Ok(good()));
        let req = Request::post("/v1/other").body(Body::empty()).unwrap();
        let res = a.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn statuses() {
        assert_eq!(status_of(ErrorCode::TokenInvalid), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of(ErrorCode::TokenExpired), StatusCode::GONE);
        assert_eq!(status_of(ErrorCode::CertRequired), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of(ErrorCode::CsrMismatch), StatusCode::BAD_REQUEST);
        assert_eq!(
            status_of(ErrorCode::Overloaded),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
}
