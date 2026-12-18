use crate::regional::{Refusal, Regional};
use crate::registry::{Pre, Registry, RegistryError};
use axum::extract::{FromRef, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use proto::regional::{CredentialReq, EnrolmentState, EnrolmentView};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

pub const REGIONS: &str = "/gcp/v1/regions";
pub const TENANTS: &str = "/gcp/v1/tenants";

pub const ENDPOINTS: &str = "/gcp/v1/endpoints";
const UNREACHABLE: &str = "region_unreachable";

#[derive(Clone)]
pub struct App {
    pub reg: Arc<Registry>,
    pub regional: Arc<dyn Regional>,
    pub ttl_s: u64,
    pub clock: fn() -> u64,
}

impl FromRef<App> for Arc<Registry> {
    fn from_ref(a: &App) -> Self {
        a.reg.clone()
    }
}

pub struct Failure(StatusCode, &'static str, String);

impl From<RegistryError> for Failure {
    fn from(e: RegistryError) -> Self {
        let (status, code) = match e {
            RegistryError::BadName | RegistryError::BadAddress => {
                (StatusCode::BAD_REQUEST, "bad_request")
            }
            RegistryError::Exists => (StatusCode::CONFLICT, "tenant_exists"),
            RegistryError::UnknownRegion => (StatusCode::NOT_FOUND, "unknown_region"),
            RegistryError::UnknownTenant => (StatusCode::NOT_FOUND, "unknown_tenant"),
            RegistryError::NoRegion => (StatusCode::CONFLICT, "no_region"),
            RegistryError::Store(_) => (StatusCode::INTERNAL_SERVER_ERROR, "store"),
        };
        Failure(status, code, e.to_string())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let body = json!({ "code": self.1, "msg": self.2 });
        (self.0, Json(body)).into_response()
    }
}

pub fn router(app: App) -> Router {
    Router::new()
        .route(REGIONS, get(regions))
        .route("/gcp/v1/regions/{id}", put(set_region))
        .route(TENANTS, post(add_tenant).get(tenants))
        .route("/gcp/v1/tenants/{name}", get(tenant).delete(remove_tenant))
        .route(ENDPOINTS, post(pre_register).get(pre_list))
        .route("/gcp/v1/endpoints/{pre_id}", get(pre_one))
        .route("/gcp/v1/endpoints/{pre_id}/credential", post(pre_collect))
        .with_state(app)
}

#[derive(Deserialize)]
struct RegionBody {
    rcp: String,
    eki: String,
}

#[derive(Deserialize)]
struct TenantBody {
    name: String,
    region: Option<String>,
}

#[derive(Serialize)]
struct Regions {
    regions: Vec<crate::registry::RegionView>,
}

#[derive(Serialize)]
struct Tenants {
    tenants: Vec<crate::registry::TenantView>,
}

async fn regions(State(r): State<Arc<Registry>>) -> Json<Regions> {
    Json(Regions {
        regions: r.regions(),
    })
}

async fn set_region(
    State(r): State<Arc<Registry>>,
    Path(id): Path<String>,
    Json(b): Json<RegionBody>,
) -> Result<Json<Regions>, Failure> {
    r.set_region(&id, &b.rcp, &b.eki)?;
    Ok(Json(Regions {
        regions: r.regions(),
    }))
}

async fn add_tenant(
    State(r): State<Arc<Registry>>,
    Json(b): Json<TenantBody>,
) -> Result<(StatusCode, Json<crate::registry::TenantView>), Failure> {
    let t = r.add_tenant(&b.name, b.region.as_deref())?;
    Ok((StatusCode::CREATED, Json(t)))
}

async fn tenants(State(r): State<Arc<Registry>>) -> Json<Tenants> {
    Json(Tenants {
        tenants: r.tenants(),
    })
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        let status = match r.code.as_str() {
            "label_in_use" => StatusCode::CONFLICT,
            "unknown_tenant" => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_GATEWAY,
        };
        Failure(status, "region", r.msg)
    }
}

#[derive(Deserialize)]
struct PreBody {
    tenant: String,
    group: String,
    label: Option<String>,
    ttl_s: Option<u64>,
}

#[derive(Serialize)]
struct PreView {
    pre_id: String,
    tenant: String,
    label: String,
    group: String,
    region: String,
    cell: Option<String>,
    created_at_s: u64,
    expires_at_s: u64,
    state: String,
    ep_id: Option<String>,
    serial: Option<String>,
    error: Option<String>,
    token: Option<String>,
    queued: bool,
    ready: bool,
}

fn state_name(s: EnrolmentState) -> &'static str {
    match s {
        EnrolmentState::Pending => "pending",
        EnrolmentState::Enrolled => "enrolled",
        EnrolmentState::Expired => "expired",
    }
}

async fn view_of(app: &App, p: Pre) -> PreView {
    let rcp = app.reg.region_rcp(&p.region).unwrap_or_default();
    let live = if p.queued {
        Ok(None)
    } else {
        app.regional.enrolment(&p.region, &rcp, &p.pre_id).await
    };
    let (state, ep_id, serial, cell, error) = match live {
        Ok(None) if p.queued => ("queued".to_string(), None, None, None, None),
        Ok(Some(EnrolmentView {
            state,
            ep_id,
            serial,
            cell,
            ..
        })) => (state_name(state).to_string(), ep_id, serial, cell, None),
        Ok(None) => ("lost".into(), None, None, None, None),
        Err(e) => ("unknown".into(), None, None, None, Some(e.msg)),
    };
    if state == "enrolled" && p.waiting_token.is_some() {
        let _ = app.reg.forget(&p.pre_id);
    }
    let ready = p.waiting_token.is_some() && state == "pending";
    PreView {
        pre_id: p.pre_id,
        tenant: p.tenant,
        label: p.label,
        group: p.group,
        region: p.region,
        cell: cell.or(p.cell),
        created_at_s: p.created_at_s,
        expires_at_s: p.expires_at_s,
        state,
        ep_id,
        serial,
        error,
        token: None,
        queued: p.queued,
        ready,
    }
}

async fn pre_register(
    State(app): State<App>,
    Json(b): Json<PreBody>,
) -> Result<(StatusCode, Json<PreView>), Failure> {
    let (pre_id, home) = app.reg.next_pre(&b.tenant)?;
    let ttl_s = b.ttl_s.unwrap_or(app.ttl_s);
    let req = CredentialReq {
        tenant: b.tenant.clone(),
        group: b.group.clone(),
        ttl_s,
        label: pre_id.clone(),
    };
    let now = (app.clock)();
    let mut pre = Pre {
        pre_id,
        tenant: b.tenant,
        label: b.label.unwrap_or_default(),
        group: b.group,
        region: home.region.clone(),
        cell: None,
        created_at_s: now,
        expires_at_s: now + ttl_s,
        queued: false,
        ttl_s,
        waiting_token: None,
    };
    match app.regional.credential(&home.region, &home.rcp, req).await {
        Ok(got) => {
            pre.cell = got.cell;
            pre.expires_at_s = got.expires_at_s;
            pre.waiting_token = Some(got.token.clone());
            app.reg.record_pre(pre.clone())?;
            let mut view = view_of(&app, pre).await;
            view.token = Some(got.token);
            Ok((StatusCode::CREATED, Json(view)))
        }
        Err(r) if r.code == UNREACHABLE => {
            pre.queued = true;
            app.reg.record_pre(pre.clone())?;
            Ok((StatusCode::ACCEPTED, Json(view_of(&app, pre).await)))
        }
        Err(r) => Err(r.into()),
    }
}

pub async fn flush(app: &App) -> usize {
    let mut sent = 0;
    for mut pre in app.reg.queued() {
        let Some(rcp) = app.reg.region_rcp(&pre.region) else {
            continue;
        };
        let req = CredentialReq {
            tenant: pre.tenant.clone(),
            group: pre.group.clone(),
            ttl_s: pre.ttl_s,
            label: pre.pre_id.clone(),
        };
        match app.regional.credential(&pre.region, &rcp, req).await {
            Ok(got) => {
                pre.queued = false;
                pre.cell = got.cell;
                pre.expires_at_s = got.expires_at_s;
                pre.waiting_token = Some(got.token);
            }
            Err(r) if r.code == UNREACHABLE => continue,
            Err(_) => pre.queued = false,
        }
        if app.reg.record_pre(pre).is_ok() {
            sent += 1;
        }
    }
    sent
}

#[derive(Serialize)]
struct Handed {
    token: String,
}

async fn pre_collect(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Handed>, Failure> {
    let none = || {
        Failure(
            StatusCode::NOT_FOUND,
            "no_credential",
            "no credential is waiting for this endpoint".into(),
        )
    };
    let pre = app.reg.pre(&id).ok_or_else(none)?;
    let view = view_of(&app, pre).await;
    match app.reg.waiting(&id) {
        Some(token) if view.state == "pending" => Ok(Json(Handed { token })),
        _ => Err(none()),
    }
}

#[derive(Deserialize)]
struct PreQuery {
    tenant: Option<String>,
}

async fn pre_list(State(app): State<App>, Query(q): Query<PreQuery>) -> Json<serde_json::Value> {
    let mut out = Vec::new();
    for p in app.reg.pres(q.tenant.as_deref()) {
        out.push(view_of(&app, p).await);
    }
    Json(json!({ "endpoints": out }))
}

async fn pre_one(State(app): State<App>, Path(id): Path<String>) -> Result<Json<PreView>, Failure> {
    let p = app.reg.pre(&id).ok_or(Failure(
        StatusCode::NOT_FOUND,
        "unknown_endpoint",
        "unknown pre-registered endpoint".into(),
    ))?;
    Ok(Json(view_of(&app, p).await))
}

async fn remove_tenant(
    State(r): State<Arc<Registry>>,
    Path(name): Path<String>,
) -> Result<StatusCode, Failure> {
    if r.remove_tenant(&name)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(Failure(
            StatusCode::NOT_FOUND,
            "unknown_tenant",
            "unknown tenant".into(),
        ))
    }
}

async fn tenant(
    State(r): State<Arc<Registry>>,
    Path(name): Path<String>,
) -> Result<Json<crate::registry::TenantView>, Failure> {
    r.tenant(&name).map(Json).ok_or(Failure(
        StatusCode::NOT_FOUND,
        "unknown_tenant",
        "unknown tenant".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    async fn call(app: &Router, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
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

    struct Fake {
        down: bool,
        taken: Option<&'static str>,
    }

    impl Regional for Fake {
        fn credential(
            &self,
            _region: &str,
            _rcp: &str,
            req: CredentialReq,
        ) -> crate::regional::Fut<proto::regional::CredentialReply> {
            let (down, taken) = (self.down, self.taken);
            Box::pin(async move {
                if down {
                    return Err(Refusal {
                        code: "region_unreachable".into(),
                        msg: "down".into(),
                    });
                }
                if taken == Some(req.label.as_str()) {
                    return Err(Refusal {
                        code: "label_in_use".into(),
                        msg: "taken".into(),
                    });
                }
                Ok(proto::regional::CredentialReply {
                    token: format!("tok-{}", req.label),
                    expires_at_s: NOW + req.ttl_s,
                    cell: Some("cell-x".into()),
                })
            })
        }

        fn enrolment(
            &self,
            _region: &str,
            _rcp: &str,
            label: &str,
        ) -> crate::regional::Fut<Option<EnrolmentView>> {
            let (down, label) = (self.down, label.to_string());
            Box::pin(async move {
                if down {
                    return Err(Refusal {
                        code: "region_unreachable".into(),
                        msg: "down".into(),
                    });
                }
                Ok(Some(EnrolmentView {
                    label,
                    state: EnrolmentState::Pending,
                    tenant: "veltris".into(),
                    group: "staff".into(),
                    expires_at_s: Some(NOW + TTL),
                    ep_id: None,
                    cell: Some("cell-x".into()),
                    serial: None,
                }))
            })
        }
    }

    const NOW: u64 = 1_000;
    const TTL: u64 = 600;

    fn clock() -> u64 {
        NOW
    }

    fn with(fake: Fake) -> App {
        App {
            reg: Arc::new(Registry::open(None).unwrap()),
            regional: Arc::new(fake),
            ttl_s: TTL,
            clock,
        }
    }

    fn calm() -> App {
        with(Fake {
            down: false,
            taken: None,
        })
    }

    async fn app() -> Router {
        let app = router(calm());
        let a = r#"{"rcp":"127.0.0.1:19104","eki":"127.0.0.1:19105"}"#;
        let b = r#"{"rcp":"127.0.0.1:19204","eki":"127.0.0.1:19205"}"#;
        call(&app, "PUT", "/gcp/v1/regions/region-a", a).await;
        call(&app, "PUT", "/gcp/v1/regions/region-b", b).await;
        app
    }

    #[tokio::test]
    async fn created() {
        let a = app().await;
        let (s, v) = call(
            &a,
            "POST",
            TENANTS,
            r#"{"name":"veltris","region":"region-b"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(v["region"], "region-b");
        assert_eq!(v["rcp"], "127.0.0.1:19204");
    }

    #[tokio::test]
    async fn removed() {
        let a = app().await;
        call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        let (s, _) = call(&a, "DELETE", "/gcp/v1/tenants/t1", "").await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = call(&a, "GET", "/gcp/v1/tenants/t1", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(&a, "DELETE", "/gcp/v1/tenants/t1", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn placed() {
        let a = app().await;
        let (_, v) = call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        assert_eq!(v["region"], "region-a");
        let (_, v) = call(&a, "POST", TENANTS, r#"{"name":"t2"}"#).await;
        assert_eq!(v["region"], "region-b");
    }

    #[tokio::test]
    async fn looked_up() {
        let a = app().await;
        call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        let (s, v) = call(&a, "GET", "/gcp/v1/tenants/t1", "").await;
        assert_eq!(
            (s, v["region"].as_str()),
            (StatusCode::OK, Some("region-a"))
        );
        let (s, v) = call(&a, "GET", "/gcp/v1/tenants/nope", "").await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_tenant"))
        );
    }

    #[tokio::test]
    async fn duplicate() {
        let a = app().await;
        call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        let (s, v) = call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::CONFLICT, Some("tenant_exists"))
        );
    }

    #[tokio::test]
    async fn bad_region() {
        let a = app().await;
        let (s, v) = call(&a, "POST", TENANTS, r#"{"name":"t1","region":"z"}"#).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_region"))
        );
    }

    #[tokio::test]
    async fn bad_name() {
        let a = app().await;
        let (s, _) = call(&a, "POST", TENANTS, r#"{"name":"Bad Name"}"#).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn no_region_yet() {
        let a = router(calm());
        let (s, v) = call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::CONFLICT, Some("no_region"))
        );
    }

    #[tokio::test]
    async fn listed() {
        let a = app().await;
        call(&a, "POST", TENANTS, r#"{"name":"t1"}"#).await;
        let (_, v) = call(&a, "GET", TENANTS, "").await;
        assert_eq!(v["tenants"].as_array().unwrap().len(), 1);
        let (_, v) = call(&a, "GET", REGIONS, "").await;
        assert_eq!(v["regions"][0]["tenants"], 1);
        assert_eq!(v["regions"][1]["tenants"], 0);
    }

    #[tokio::test]
    async fn pre_registered() {
        let a = app().await;
        call(
            &a,
            "POST",
            TENANTS,
            r#"{"name":"veltris","region":"region-a"}"#,
        )
        .await;
        let (s, v) = call(
            &a,
            "POST",
            ENDPOINTS,
            r#"{"tenant":"veltris","group":"staff","label":"laptop"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(v["pre_id"], "pre-0001");
        assert_eq!(v["token"], "tok-pre-0001");
        assert_eq!(v["region"], "region-a");
        assert_eq!(v["cell"], "cell-x");
        assert_eq!(v["state"], "pending");
        assert_eq!(v["expires_at_s"], NOW + TTL);
        let (_, v) = call(&a, "GET", ENDPOINTS, "").await;
        assert_eq!(v["endpoints"][0]["label"], "laptop");
        assert!(v["endpoints"][0]["token"].is_null());
        let (s, _) = call(&a, "GET", "/gcp/v1/endpoints/pre-0001", "").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(&a, "GET", "/gcp/v1/endpoints/pre-0009", "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn pre_needs_tenant() {
        let a = app().await;
        let (s, v) = call(&a, "POST", ENDPOINTS, r#"{"tenant":"nobody","group":"g"}"#).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_tenant"))
        );
    }

    #[tokio::test]
    async fn pre_region_down() {
        let app = with(Fake {
            down: true,
            taken: None,
        });
        let r = router(app.clone());
        call(
            &r,
            "PUT",
            "/gcp/v1/regions/region-a",
            r#"{"rcp":"127.0.0.1:19104","eki":"127.0.0.1:19105"}"#,
        )
        .await;
        call(&r, "POST", TENANTS, r#"{"name":"veltris"}"#).await;
        let (s, v) = call(&r, "POST", ENDPOINTS, r#"{"tenant":"veltris","group":"g"}"#).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(v["state"], "queued");
        assert!(v["token"].is_null());
        assert_eq!(flush(&app).await, 0);
        assert_eq!(app.reg.queued().len(), 1);
    }

    #[tokio::test]
    async fn queued_then_served() {
        let down = with(Fake {
            down: true,
            taken: None,
        });
        let r = router(down.clone());
        call(
            &r,
            "PUT",
            "/gcp/v1/regions/region-a",
            r#"{"rcp":"127.0.0.1:19104","eki":"127.0.0.1:19105"}"#,
        )
        .await;
        call(&r, "POST", TENANTS, r#"{"name":"veltris"}"#).await;
        call(&r, "POST", ENDPOINTS, r#"{"tenant":"veltris","group":"g"}"#).await;
        let up = App {
            regional: Arc::new(Fake {
                down: false,
                taken: None,
            }),
            ..down
        };
        assert_eq!(flush(&up).await, 1);
        assert!(up.reg.queued().is_empty());
        let r = router(up);
        let (_, v) = call(&r, "GET", "/gcp/v1/endpoints/pre-0001", "").await;
        assert_eq!(v["state"], "pending");
        assert_eq!(v["ready"], true);
        let (s, t) = call(&r, "POST", "/gcp/v1/endpoints/pre-0001/credential", "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(t["token"], "tok-pre-0001");
        let (s, t) = call(&r, "POST", "/gcp/v1/endpoints/pre-0001/credential", "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(t["token"], "tok-pre-0001");
    }
}
