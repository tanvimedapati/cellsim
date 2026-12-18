use common::client::{CallFailure, HttpClient};
use common::pki::{read, CA_CERT, CELL_CERT, CELL_KEY, REGIONAL_NAME};
use common::tls;
use proto::regional::{
    CredentialReply, CredentialReq, EnrolmentView, RCP_CREDENTIALS, RCP_ENROLMENTS,
};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

const OK: u16 = 200;
const NOT_FOUND: u16 = 404;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: String,
    pub msg: String,
}

pub type Fut<T> = Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send>>;

pub trait Regional: Send + Sync {
    fn credential(&self, region: &str, rcp: &str, req: CredentialReq) -> Fut<CredentialReply>;
    fn enrolment(&self, region: &str, rcp: &str, label: &str) -> Fut<Option<EnrolmentView>>;
}

pub struct HttpRegional {
    tls: HashMap<String, Arc<rustls::ClientConfig>>,
    wait: Duration,
}

fn unreachable(msg: impl std::fmt::Display) -> Refusal {
    Refusal {
        code: "region_unreachable".into(),
        msg: msg.to_string(),
    }
}

impl HttpRegional {
    pub fn load(dirs: &[(String, String)], wait: Duration) -> Result<Self, String> {
        let mut map = HashMap::new();
        for (region, dir) in dirs {
            let dir = Path::new(dir);
            let ca = read(dir, CA_CERT).map_err(|e| format!("{region}: {e}"))?;
            let cert = read(dir, CELL_CERT).map_err(|e| format!("{region}: {e}"))?;
            let key = read(dir, CELL_KEY).map_err(|e| format!("{region}: {e}"))?;
            let cfg = tls::client_config(&ca, Some((&cert, &key)))
                .map_err(|e| format!("{region}: {e:?}"))?;
            map.insert(region.clone(), cfg);
        }
        Ok(Self { tls: map, wait })
    }

    fn client(&self, region: &str, rcp: &str) -> Result<HttpClient, Refusal> {
        let cfg = self
            .tls
            .get(region)
            .ok_or_else(|| unreachable(format!("no client certificate for {region}")))?;
        let addr: SocketAddr = rcp.parse().map_err(unreachable)?;
        HttpClient::tls(addr, cfg.clone(), REGIONAL_NAME, self.wait).map_err(unreachable)
    }
}

impl Regional for HttpRegional {
    fn credential(&self, region: &str, rcp: &str, req: CredentialReq) -> Fut<CredentialReply> {
        let client = self.client(region, rcp);
        Box::pin(async move {
            let reply: Result<CredentialReply, CallFailure> =
                client?.call(RCP_CREDENTIALS, &req).await;
            reply.map_err(|f| {
                if let CallFailure::Transport(e) = &f {
                    return unreachable(e);
                }
                let r = f.into_reply();
                Refusal {
                    code: serde_json::to_value(r.code)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default(),
                    msg: r.msg,
                }
            })
        })
    }

    fn enrolment(&self, region: &str, rcp: &str, label: &str) -> Fut<Option<EnrolmentView>> {
        let client = self.client(region, rcp);
        let path = format!("{RCP_ENROLMENTS}/{label}");
        Box::pin(async move {
            let raw = client?.get(&path).await.map_err(unreachable)?;
            match raw.status {
                OK => serde_json::from_slice(&raw.body)
                    .map(Some)
                    .map_err(unreachable),
                NOT_FOUND => Ok(None),
                other => Err(unreachable(format!("region answered {other}"))),
            }
        })
    }
}
