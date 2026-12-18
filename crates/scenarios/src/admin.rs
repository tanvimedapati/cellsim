use common::client::HttpClient;
use common::config::Settings;
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use proto::admin::{PolicyChange, TokenReply, TokenReq};
use proto::policy::{PeerRule, SignedBundle};
use proto::regional::{TenantAssign, RCP_TENANTS};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WAIT: Duration = Duration::from_secs(30);
const TOKENS: &str = "/rcp/v1/tokens";
const POLICY: &str = "/rcp/v1/policy";
const ENDPOINTS: &str = "/rcp/v1/endpoints";
const NO_CONTENT: u16 = 204;
const OK: u16 = 200;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub struct Admin {
    http: HttpClient,
    cell: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub at_ms: u64,
    pub ver: u64,
}

impl Admin {
    pub fn connect(cfg: &Settings) -> Result<Self, String> {
        let dir = Path::new(&cfg.tls.dir);
        let ca = read(dir, CA_CERT).map_err(|e| e.to_string())?;
        let cert = read(dir, CELL_CERT).map_err(|e| e.to_string())?;
        let key = read(dir, CELL_KEY).map_err(|e| e.to_string())?;
        let tls_cfg = tls::client_config(&ca, Some((&cert, &key))).map_err(|e| format!("{e:?}"))?;
        let addr = cfg.rcp_addr();
        let http =
            HttpClient::tls(addr, tls_cfg, REGIONAL_NAME, WAIT).map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            cell: cfg.run.cell_id.clone(),
        })
    }

    pub async fn assign(&self, tenant: &str) -> Result<(), String> {
        let body = serde_json::to_vec(&TenantAssign {
            cell: self.cell.clone(),
        })
        .map_err(|e| e.to_string())?;
        let raw = self
            .http
            .put(&format!("{RCP_TENANTS}/{tenant}"), body)
            .await
            .map_err(|e| e.to_string())?;
        if raw.status != OK {
            return Err(format!(
                "assign {tenant} to {} answered {}: {}",
                self.cell,
                raw.status,
                String::from_utf8_lossy(&raw.body)
            ));
        }
        Ok(())
    }

    pub async fn unassign(&self, tenant: &str) -> Result<(), String> {
        let raw = self
            .http
            .delete(&format!("{RCP_TENANTS}/{tenant}"))
            .await
            .map_err(|e| e.to_string())?;
        if raw.status != NO_CONTENT {
            return Err(format!("unassign {tenant} answered {}", raw.status));
        }
        Ok(())
    }

    pub async fn tokens(
        &self,
        tenant: &str,
        group: &str,
        count: usize,
        ttl_s: u64,
    ) -> Result<Vec<String>, String> {
        let req = TokenReq {
            tenant: tenant.into(),
            group: group.into(),
            count: count as u32,
            ttl_s,
        };
        let reply: TokenReply = self
            .http
            .call(TOKENS, &req)
            .await
            .map_err(|f| format!("{:?}", f.into_reply()))?;
        Ok(reply.tokens)
    }

    pub async fn change_peers(
        &self,
        tenant: &str,
        groups: BTreeMap<String, Vec<String>>,
        peers: Vec<PeerRule>,
    ) -> Result<Sent, String> {
        let change = PolicyChange {
            groups: Some(groups),
            peers: Some(peers),
            ..PolicyChange::default()
        };
        let body = serde_json::to_vec(&change).map_err(|e| e.to_string())?;
        let at_ms = now_ms();
        let raw = self
            .http
            .put(&format!("{POLICY}/{tenant}"), body)
            .await
            .map_err(|e| e.to_string())?;
        if raw.status != OK {
            return Err(format!("policy change answered {}", raw.status));
        }
        let signed: SignedBundle = serde_json::from_slice(&raw.body).map_err(|e| e.to_string())?;
        Ok(Sent {
            at_ms,
            ver: signed.ver,
        })
    }

    pub async fn act(&self, action: &str, eps: &[String]) -> Result<u64, String> {
        let at_ms = now_ms();
        for ep in eps {
            let raw = self
                .http
                .post(&format!("{ENDPOINTS}/{ep}/{action}"), Vec::new())
                .await
                .map_err(|e| e.to_string())?;
            if raw.status != OK {
                return Err(format!("{action} {ep} answered {}", raw.status));
            }
        }
        Ok(at_ms)
    }

    pub async fn publish(&self, tenant: &str, change: &PolicyChange) -> Result<Sent, String> {
        let body = serde_json::to_vec(change).map_err(|e| e.to_string())?;
        let at_ms = now_ms();
        let raw = self
            .http
            .put(&format!("{POLICY}/{tenant}"), body)
            .await
            .map_err(|e| e.to_string())?;
        if raw.status != OK {
            return Err(format!("policy change answered {}", raw.status));
        }
        let signed: SignedBundle = serde_json::from_slice(&raw.body).map_err(|e| e.to_string())?;
        Ok(Sent {
            at_ms,
            ver: signed.ver,
        })
    }

    pub async fn suspend(&self, eps: &[String]) -> Result<u64, String> {
        let at_ms = now_ms();
        for ep in eps {
            let raw = self
                .http
                .post(&format!("{ENDPOINTS}/{ep}/suspend"), Vec::new())
                .await
                .map_err(|e| e.to_string())?;
            if raw.status != OK {
                return Err(format!("suspend {ep} answered {}", raw.status));
            }
        }
        Ok(at_ms)
    }
}
