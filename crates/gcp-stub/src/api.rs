use crate::registry::{Registry, RegistryError};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

pub const REGIONS: &str = "/gcp/v1/regions";
pub const TENANTS: &str = "/gcp/v1/tenants";

pub struct Failure(StatusCode, &'static str, String);

impl From<RegistryError> for Failure {
    fn from(e: RegistryError) -> Self {
        let (status, code) = match e {
            RegistryError::BadName | RegistryError::BadAddress => {
                (StatusCode::BAD_REQUEST, "bad_request")
            }
            RegistryError::Exists => (StatusCode::CONFLICT, "tenant_exists"),
            RegistryError::UnknownRegion => (StatusCode::NOT_FOUND, "unknown_region"),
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

pub fn router(reg: Arc<Registry>) -> Router {
    Router::new()
        .route(REGIONS, get(regions))
        .route("/gcp/v1/regions/{id}", put(set_region))
        .route(TENANTS, post(add_tenant).get(tenants))
        .route("/gcp/v1/tenants/{name}", get(tenant))
        .with_state(reg)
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

    async fn app() -> Router {
        let app = router(Arc::new(Registry::open(None).unwrap()));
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
        let a = router(Arc::new(Registry::open(None).unwrap()));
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
}
