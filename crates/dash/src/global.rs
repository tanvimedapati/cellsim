use common::client::HttpClient;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

const REGIONS: &str = "/gcp/v1/regions";
const TENANTS: &str = "/gcp/v1/tenants";
const ENDPOINTS: &str = "/gcp/v1/endpoints";
const OK: u16 = 200;
const CREATED: u16 = 201;
const ACCEPTED: u16 = 202;
const NO_CONTENT: u16 = 204;
const NOT_FOUND: u16 = 404;

#[derive(Deserialize)]
pub struct GlobalCfg {
    pub addr: String,
    pub tls_dir: String,
    pub wait_s: u64,
}

pub struct Global {
    http: HttpClient,
}

pub struct Refused {
    pub status: u16,
    pub msg: String,
}

fn refused(status: u16, body: &[u8]) -> Refused {
    let text = String::from_utf8_lossy(body);
    let msg = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v["msg"].as_str().map(String::from))
        .unwrap_or_else(|| text.to_string());
    Refused { status, msg }
}

fn down(e: impl std::fmt::Display) -> Refused {
    Refused {
        status: 0,
        msg: format!("global control plane unreachable: {e}"),
    }
}

impl Global {
    pub fn connect(cfg: &GlobalCfg) -> Result<Self, String> {
        let dir = Path::new(&cfg.tls_dir);
        let ca = read(dir, CA_CERT).map_err(|e| e.to_string())?;
        let cert = read(dir, CELL_CERT).map_err(|e| e.to_string())?;
        let key = read(dir, CELL_KEY).map_err(|e| e.to_string())?;
        let tls_cfg = tls::client_config(&ca, Some((&cert, &key))).map_err(|e| format!("{e:?}"))?;
        let addr: SocketAddr = cfg.addr.parse().map_err(|e| format!("global addr: {e}"))?;
        let http = HttpClient::tls(
            addr,
            tls_cfg,
            REGIONAL_NAME,
            Duration::from_secs(cfg.wait_s),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { http })
    }

    async fn list(&self, path: &str, key: &str) -> Result<Vec<Value>, Refused> {
        let raw = self.http.get(path).await.map_err(down)?;
        if raw.status != OK {
            return Err(refused(raw.status, &raw.body));
        }
        let v: Value = serde_json::from_slice(&raw.body).map_err(down)?;
        Ok(v[key].as_array().cloned().unwrap_or_default())
    }

    pub async fn regions(&self) -> Result<Vec<Value>, Refused> {
        self.list(REGIONS, "regions").await
    }

    pub async fn tenants(&self) -> Result<Vec<Value>, Refused> {
        self.list(TENANTS, "tenants").await
    }

    pub async fn place(&self, name: &str, region: Option<&str>) -> Result<Value, Refused> {
        let body = json!({"name": name, "region": region})
            .to_string()
            .into_bytes();
        let raw = self.http.post(TENANTS, body).await.map_err(down)?;
        if raw.status != CREATED {
            return Err(refused(raw.status, &raw.body));
        }
        serde_json::from_slice(&raw.body).map_err(down)
    }

    pub async fn pre_register(
        &self,
        tenant: &str,
        group: &str,
        label: &str,
    ) -> Result<Value, Refused> {
        let body = json!({"tenant": tenant, "group": group, "label": label})
            .to_string()
            .into_bytes();
        let raw = self.http.post(ENDPOINTS, body).await.map_err(down)?;
        if raw.status != CREATED && raw.status != ACCEPTED {
            return Err(refused(raw.status, &raw.body));
        }
        serde_json::from_slice(&raw.body).map_err(down)
    }

    pub async fn collect(&self, pre: &str) -> Result<String, Refused> {
        let raw = self
            .http
            .post(&format!("{ENDPOINTS}/{pre}/credential"), Vec::new())
            .await
            .map_err(down)?;
        if raw.status != OK {
            return Err(refused(raw.status, &raw.body));
        }
        let v: Value = serde_json::from_slice(&raw.body).map_err(down)?;
        v["token"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| down("no credential in reply"))
    }

    pub async fn pre_list(&self) -> Result<Vec<Value>, Refused> {
        self.list(ENDPOINTS, "endpoints").await
    }

    pub async fn remove(&self, name: &str) -> Result<bool, Refused> {
        let raw = self
            .http
            .delete(&format!("{TENANTS}/{name}"))
            .await
            .map_err(down)?;
        match raw.status {
            NO_CONTENT => Ok(true),
            NOT_FOUND => Ok(false),
            other => Err(refused(other, &raw.body)),
        }
    }
}
