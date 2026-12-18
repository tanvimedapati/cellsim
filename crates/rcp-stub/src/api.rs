use crate::control::{Control, ControlError};
use crate::peers::Peers;
use crate::policy::PolicyAuthor;
use crate::registrar::{RegError, Registrar};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use proto::admin::{EndpointStatus, EndpointView, PolicyChange, TokenReply, TokenReq};
use proto::ep::RegisterReply;
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::SignedBundle;
use proto::regional::{
    CellInfo, CellList, CertReply, CertReq, ControlKind, CredentialReply, CredentialReq,
    EnrolmentView, PeerInfo, PeerReq, RegisterReq, TenantAssign, TenantList, TenantRow, RCP_CELLS,
    RCP_CREDENTIALS, RCP_ENROLMENTS, RCP_PEERS, RCP_TENANTS,
};
use serde::Deserialize;
use std::sync::Arc;

pub struct App<C> {
    pub reg: Registrar<C>,
    pub author: PolicyAuthor,
    pub clock: fn() -> u64,
    pub peers: Peers,
}

pub struct Failure(ErrorCode, String);

pub fn status_of(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::TokenInvalid => StatusCode::UNAUTHORIZED,
        ErrorCode::TokenUsed => StatusCode::CONFLICT,
        ErrorCode::TokenExpired => StatusCode::GONE,
        ErrorCode::LabelInUse => StatusCode::CONFLICT,
        ErrorCode::UnknownEndpoint | ErrorCode::UnknownCell | ErrorCode::UnknownTenant => {
            StatusCode::NOT_FOUND
        }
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
        .route(RCP_PEERS, post(peer::<C>))
        .route(RCP_CELLS, post(join::<C>).get(cells::<C>))
        .route(RCP_TENANTS, get(tenants::<C>))
        .route(RCP_CREDENTIALS, post(credential::<C>))
        .route(&format!("{RCP_ENROLMENTS}/{{label}}"), get(enrolment::<C>))
        .route(
            "/rcp/v1/tenants/{tenant}",
            put(assign::<C>).delete(unassign::<C>),
        )
        .route("/rcp/v1/certs/sign", post(certs::<C>))
        .route("/rcp/v1/policy/{tenant}", get(bundle::<C>).put(change::<C>))
        .route("/rcp/v1/endpoints/{ep}/suspend", post(suspend::<C>))
        .route("/rcp/v1/endpoints/{ep}/resume", post(resume::<C>))
        .route("/rcp/v1/endpoints/{ep}/keys/revoke", post(revoke_keys::<C>))
        .route("/rcp/v1/endpoints/{ep}/keys/issue", post(issue_keys::<C>))
        .with_state(app)
}

async fn tokens<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<TokenReq>,
) -> Result<Json<TokenReply>, Failure> {
    if !a.reg.known(&q.tenant) {
        return Err(unknown_tenant(&q.tenant));
    }
    let made = a
        .reg
        .tokens()
        .make(&q.tenant, &q.group, q.count, q.ttl_s, (a.clock)());
    let tokens = made.map_err(|e| Failure(ErrorCode::UpstreamUnavailable, e.to_string()))?;
    Ok(Json(TokenReply { tokens }))
}

async fn join<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<CellInfo>,
) -> Result<Json<CellInfo>, Failure> {
    a.reg
        .join(&q)
        .map_err(|e| Failure(ErrorCode::UnknownCell, e.to_string()))?;
    Ok(Json(q))
}

async fn credential<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<CredentialReq>,
) -> Result<Json<CredentialReply>, Failure> {
    if !a.reg.known(&q.tenant) {
        return Err(unknown_tenant(&q.tenant));
    }
    Ok(Json(a.reg.credential(&q, (a.clock)())?))
}

async fn enrolment<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(label): Path<String>,
) -> Result<Json<EnrolmentView>, Failure> {
    a.reg
        .enrolment(&label, (a.clock)())
        .map(Json)
        .ok_or_else(|| Failure(ErrorCode::UnknownEndpoint, format!("no enrolment {label}")))
}

fn unknown_tenant(tenant: &str) -> Failure {
    Failure(
        ErrorCode::UnknownTenant,
        format!("{tenant} is not assigned to this region"),
    )
}

async fn tenants<C: Control + 'static>(State(a): State<Arc<App<C>>>) -> Json<TenantList> {
    Json(TenantList {
        tenants: a
            .reg
            .assigned()
            .into_iter()
            .map(|(tenant, cell)| TenantRow { tenant, cell })
            .collect(),
    })
}

fn assign_failure(e: ControlError) -> Failure {
    match e {
        ControlError::UnknownCell => Failure(ErrorCode::UnknownCell, e.to_string()),
        ControlError::BadName => Failure(ErrorCode::CsrMismatch, e.to_string()),
        other => Failure(ErrorCode::UpstreamUnavailable, other.to_string()),
    }
}

async fn assign<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(tenant): Path<String>,
    Json(q): Json<TenantAssign>,
) -> Result<Json<TenantRow>, Failure> {
    a.reg.assign(&tenant, &q.cell).map_err(assign_failure)?;
    Ok(Json(TenantRow {
        tenant,
        cell: q.cell,
    }))
}

async fn unassign<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(tenant): Path<String>,
) -> Result<StatusCode, Failure> {
    match a.reg.unassign(&tenant).map_err(assign_failure)? {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(unknown_tenant(&tenant)),
    }
}

async fn cells<C: Control + 'static>(State(a): State<Arc<App<C>>>) -> Json<CellList> {
    Json(CellList {
        cells: a.reg.cells(),
        silent: a.reg.silent(),
    })
}

async fn peer<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<PeerReq>,
) -> Result<Json<PeerInfo>, Failure> {
    a.peers
        .lookup(&q.addr)
        .map(Json)
        .ok_or_else(|| Failure(ErrorCode::PeerDenied, "unknown address".into()))
}

async fn register<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<RegisterReq>,
) -> Result<Json<RegisterReply>, Failure> {
    Ok(Json(a.reg.register(&q, (a.clock)())?))
}

async fn certs<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Json(q): Json<CertReq>,
) -> Result<Json<CertReply>, Failure> {
    Ok(Json(a.reg.renew(&q, (a.clock)())?))
}

#[derive(Deserialize)]
struct Have {
    have: Option<u64>,
}

async fn bundle<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(tenant): Path<String>,
    Query(q): Query<Have>,
) -> Response {
    match a.author.newer(&tenant, q.have.unwrap_or(0), (a.clock)()) {
        Some(b) => Json(b).into_response(),
        None => StatusCode::NOT_MODIFIED.into_response(),
    }
}

async fn change<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(tenant): Path<String>,
    Json(c): Json<PolicyChange>,
) -> Result<Json<SignedBundle>, Failure> {
    if !a.reg.known(&tenant) {
        return Err(unknown_tenant(&tenant));
    }
    let signed = a.author.change(&tenant, c, (a.clock)());
    a.reg.policy_changed(&tenant, signed.ver)?;
    Ok(Json(signed))
}

fn view(ep_id: String, e: crate::registrar::Endpoint) -> EndpointView {
    EndpointView {
        ep_id,
        tenant: e.tenant,
        cell: e.cell,
        status: e.status,
        policy_ver_acked: 0,
        last_seen: None,
    }
}

async fn suspend<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(ep): Path<String>,
) -> Result<Json<EndpointView>, Failure> {
    let e = a.reg.set_status(&ep, EndpointStatus::Suspended)?;
    Ok(Json(view(ep, e)))
}

async fn resume<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(ep): Path<String>,
) -> Result<Json<EndpointView>, Failure> {
    let e = a.reg.set_status(&ep, EndpointStatus::Active)?;
    Ok(Json(view(ep, e)))
}

async fn revoke_keys<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(ep): Path<String>,
) -> Result<Json<EndpointView>, Failure> {
    let e = a.reg.keys(&ep, ControlKind::RevokeKeyset)?;
    Ok(Json(view(ep, e)))
}

async fn issue_keys<C: Control + 'static>(
    State(a): State<Arc<App<C>>>,
    Path(ep): Path<String>,
) -> Result<Json<EndpointView>, Failure> {
    let e = a.reg.keys(&ep, ControlKind::IssueKeyset)?;
    Ok(Json(view(ep, e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::TestCa;
    use crate::control::NullControl;
    use crate::policy::sample_template;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use proto::ep::Device;
    use proto::regional::ControlKind;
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

    type Sent = (ControlKind, String, Option<String>, Option<u64>);

    #[derive(Default)]
    struct Rec(std::sync::Mutex<Vec<Sent>>);

    impl Control for Arc<Rec> {
        fn send(
            &self,
            kind: ControlKind,
            tenant: &str,
            _cell: Option<&str>,
            ep_id: Option<&str>,
            ver: Option<u64>,
        ) -> Result<(), crate::control::ControlError> {
            let sent = (kind, tenant.into(), ep_id.map(String::from), ver);
            self.0.lock().unwrap().push(sent);
            Ok(())
        }
    }

    fn app() -> Router {
        app_with(NullControl)
    }

    fn app_with<C: Control + 'static>(control: C) -> Router {
        let ca = TestCa::new("test ca", LIFE).unwrap();
        let reg = Registrar::new(ca, control, 0);
        let author = PolicyAuthor::new([7; 32], sample_template());
        router(Arc::new(App {
            reg,
            author,
            clock,
            peers: Peers::new("T1".into(), "cell-2".into(), 10),
        }))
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

    fn regional() -> Router {
        let connect: crate::cells::Connect = Box::new(|_| Ok(Box::new(NullControl)));
        app_with(crate::cells::CellRouter::new(connect))
    }

    fn cell_body(cell: &str, tenant: &str) -> Vec<u8> {
        let q = CellInfo {
            cell: cell.into(),
            tenants: vec![tenant.into()],
            control: "127.0.0.1:1".into(),
        };
        serde_json::to_vec(&q).unwrap()
    }

    #[tokio::test]
    async fn joined() {
        let a = regional();
        let (s, _) = post_json(&a, RCP_CELLS, cell_body(CELL, "T1")).await;
        assert_eq!(s, StatusCode::OK);
        let (s, v) = send(&a, "GET", RCP_CELLS, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["cells"][0]["cell"], CELL);
        assert_eq!(v["cells"][0]["tenants"][0], "T1");
    }

    #[tokio::test]
    async fn no_cell() {
        let a = regional();
        let t = tokens(&a, 1).await;
        let (s, v) = post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_cell"))
        );
        post_json(&a, RCP_CELLS, cell_body(CELL, "T1")).await;
        let (s, _) = post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn other_tenants_cell() {
        let a = regional();
        post_json(&a, RCP_CELLS, cell_body(CELL, "T2")).await;
        let t = tokens(&a, 1).await;
        let (s, v) = post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_cell"))
        );
    }

    fn strict_region(name: &str) -> (Router, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("rcp-api-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let connect: crate::cells::Connect = Box::new(|_| Ok(Box::new(NullControl)));
        let router = crate::cells::CellRouter::strict(connect, &dir).unwrap();
        (app_with(router), dir)
    }

    #[tokio::test]
    async fn tenant_must_be_assigned() {
        let (a, dir) = strict_region("assigned");
        post_json(&a, RCP_CELLS, cell_body(CELL, "T1")).await;
        let q = TokenReq {
            tenant: "T1".into(),
            group: "g".into(),
            count: 1,
            ttl_s: TTL,
        };
        let want = serde_json::to_vec(&q).unwrap();
        let (s, v) = post_json(&a, "/rcp/v1/tokens", want.clone()).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_tenant"))
        );
        let (s, _) = send(
            &a,
            "PUT",
            "/rcp/v1/tenants/T1",
            &format!("{{\"cell\":\"{CELL}\"}}"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = post_json(&a, "/rcp/v1/tokens", want).await;
        assert_eq!(s, StatusCode::OK);
        let (s, v) = send(&a, "GET", RCP_TENANTS, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["tenants"][0]["tenant"], "T1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn credential_flow() {
        let (a, dir) = strict_region("credential");
        post_json(&a, RCP_CELLS, cell_body(CELL, "T1")).await;
        send(
            &a,
            "PUT",
            "/rcp/v1/tenants/T1",
            &format!("{{\"cell\":\"{CELL}\"}}"),
        )
        .await;
        let want = r#"{"tenant":"T1","group":"g","ttl_s":60,"label":"pre-1"}"#;
        let (s, v) = post_json(&a, RCP_CREDENTIALS, want.as_bytes().to_vec()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["cell"], CELL);
        let token = v["token"].as_str().unwrap().to_string();
        let (s, v) = send(&a, "GET", "/rcp/v1/enrolments/pre-1", "").await;
        assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("pending")));
        let (s, v) = post_json(&a, RCP_CREDENTIALS, want.as_bytes().to_vec()).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::CONFLICT, Some("label_in_use"))
        );
        let (s, _) = post_json(&a, "/rcp/v1/register", body(&token, &csr())).await;
        assert_eq!(s, StatusCode::OK);
        let (_, v) = send(&a, "GET", "/rcp/v1/enrolments/pre-1", "").await;
        assert_eq!(v["state"], "enrolled");
        assert_eq!(v["ep_id"], "ep-0001");
        assert_eq!(v["cell"], CELL);
        let (s, _) = send(&a, "GET", "/rcp/v1/enrolments/none", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn credential_needs_tenant() {
        let (a, dir) = strict_region("credential-tenant");
        let want = r#"{"tenant":"T1","group":"g","ttl_s":60,"label":"pre-1"}"#;
        let (s, v) = post_json(&a, RCP_CREDENTIALS, want.as_bytes().to_vec()).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_tenant"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn policy_needs_assignment() {
        let (a, dir) = strict_region("policy");
        let (s, v) = send(&a, "PUT", "/rcp/v1/policy/T1", "{}").await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_tenant"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn assign_refusals() {
        let (a, dir) = strict_region("refuse");
        let (s, v) = send(&a, "PUT", "/rcp/v1/tenants/T1", "{\"cell\":\"nope\"}").await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_cell"))
        );
        let (s, _) = send(&a, "DELETE", "/rcp/v1/tenants/T1", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(&dir).unwrap();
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

    async fn send(app: &Router, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn policy_put() {
        let rec = Arc::new(Rec::default());
        let a = app_with(rec.clone());
        let (s, v) = send(&a, "PUT", "/rcp/v1/policy/T1", r#"{"keepalive_s":30}"#).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["ver"], 2);
        let body: Value = serde_json::from_str(v["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["keepalive_s"], 30);
        assert_eq!(body["tenant"], "T1");
        assert!(common::sign::verify(
            &common::sign::public_hex(&[7; 32]),
            v["body"].as_str().unwrap(),
            v["sig"].as_str().unwrap()
        ));
        let sent = rec.0.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0],
            (ControlKind::PolicyChanged, "T1".into(), None, Some(2))
        );
    }

    #[tokio::test]
    async fn policy_get() {
        let a = app();
        let (s, v) = send(&a, "GET", "/rcp/v1/policy/T1", "").await;
        assert_eq!((s, v["ver"].as_u64()), (StatusCode::OK, Some(1)));
        let (s, _) = send(&a, "GET", "/rcp/v1/policy/T1?have=1", "").await;
        assert_eq!(s, StatusCode::NOT_MODIFIED);
        send(&a, "PUT", "/rcp/v1/policy/T1", "{}").await;
        let (s, v) = send(&a, "GET", "/rcp/v1/policy/T1?have=1", "").await;
        assert_eq!((s, v["ver"].as_u64()), (StatusCode::OK, Some(2)));
    }

    #[tokio::test]
    async fn policy_junk() {
        let (s, _) = send(&app(), "PUT", "/rcp/v1/policy/T1", "{").await;
        assert!(s.is_client_error());
    }

    #[tokio::test]
    async fn suspend_resume() {
        let rec = Arc::new(Rec::default());
        let a = app_with(rec.clone());
        let t = tokens(&a, 1).await;
        post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        let (s, v) = send(&a, "POST", "/rcp/v1/endpoints/ep-0001/suspend", "").await;
        assert_eq!(
            (s, v["status"].as_str()),
            (StatusCode::OK, Some("suspended"))
        );
        let (s, v) = send(&a, "POST", "/rcp/v1/endpoints/ep-0001/resume", "").await;
        assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("active")));
        let sent = rec.0.lock().unwrap();
        let kinds: Vec<ControlKind> = sent.iter().map(|m| m.0).collect();
        assert_eq!(
            kinds,
            vec![
                ControlKind::EndpointAdded,
                ControlKind::Suspend,
                ControlKind::Resume
            ]
        );
        assert_eq!(sent[1].2.as_deref(), Some("ep-0001"));
    }

    #[tokio::test]
    async fn key_control() {
        let rec = Arc::new(Rec::default());
        let a = app_with(rec.clone());
        let t = tokens(&a, 1).await;
        post_json(&a, "/rcp/v1/register", body(&t[0], &csr())).await;
        let (s, _) = send(&a, "POST", "/rcp/v1/endpoints/ep-0001/keys/revoke", "").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(&a, "POST", "/rcp/v1/endpoints/ep-0001/keys/issue", "").await;
        assert_eq!(s, StatusCode::OK);
        let sent = rec.0.lock().unwrap();
        let kinds: Vec<ControlKind> = sent.iter().skip(1).map(|m| m.0).collect();
        assert_eq!(
            kinds,
            vec![ControlKind::RevokeKeyset, ControlKind::IssueKeyset]
        );
    }

    #[tokio::test]
    async fn key_control_unknown() {
        let (s, _) = send(&app(), "POST", "/rcp/v1/endpoints/ep-9/keys/revoke", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn suspend_unknown() {
        let (s, v) = send(&app(), "POST", "/rcp/v1/endpoints/ep-9/suspend", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(v["code"], "unknown_endpoint");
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
