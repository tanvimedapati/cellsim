pub mod bus;
pub mod control;
pub mod join;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use common::client::HttpClient;
use common::metrics::{result_of, Dir, Meter, OK, REFUSED};
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{
    EKI_KEYSETS, GW_CERTS, GW_KEYSETS, GW_PEERS, GW_REGISTER, RCP_CERTS_SIGN, RCP_PEERS,
    RCP_REGISTER,
};
use std::sync::Arc;
use std::time::Instant;

pub const MODULE: &str = "cgw";
const JSON: &str = "application/json";
const UNREACHABLE: &str = "unreachable";

pub struct Gateway {
    rcp: HttpClient,
    eki: HttpClient,
    meter: Meter,
}

impl Gateway {
    pub fn new(rcp: HttpClient, eki: HttpClient) -> Self {
        Self {
            rcp,
            eki,
            meter: Meter::new(MODULE),
        }
    }

    async fn forward(
        &self,
        kind: &'static str,
        upstream: &HttpClient,
        path: &str,
        body: Bytes,
    ) -> Response {
        let started = Instant::now();
        self.meter.request(kind, Dir::In, OK);
        self.meter.request(kind, Dir::Fwd, OK);
        let (status, payload, upstream_result) = match upstream.post(path, body.to_vec()).await {
            Ok(raw) => {
                let status = StatusCode::from_u16(raw.status).unwrap_or(StatusCode::BAD_GATEWAY);
                let result = if status.is_success() { OK } else { REFUSED };
                (status, raw.body, result)
            }
            Err(e) => {
                let reply = ErrorReply::new(ErrorCode::UpstreamUnavailable, e.to_string());
                let body = serde_json::to_vec(&reply).unwrap_or_default();
                (StatusCode::BAD_GATEWAY, Bytes::from(body), UNREACHABLE)
            }
        };
        self.meter.request(kind, Dir::FwdReply, upstream_result);
        self.meter
            .request(kind, Dir::Reply, result_of(status.is_success()));
        self.meter.timed(kind, started.elapsed());
        (status, [(CONTENT_TYPE, JSON)], payload).into_response()
    }
}

async fn register(State(g): State<Arc<Gateway>>, body: Bytes) -> Response {
    g.forward("gw.register", &g.rcp, RCP_REGISTER, body).await
}

async fn certs(State(g): State<Arc<Gateway>>, body: Bytes) -> Response {
    g.forward("gw.certs", &g.rcp, RCP_CERTS_SIGN, body).await
}

async fn peers(State(g): State<Arc<Gateway>>, body: Bytes) -> Response {
    g.forward("gw.peers", &g.rcp, RCP_PEERS, body).await
}

async fn keysets(State(g): State<Arc<Gateway>>, body: Bytes) -> Response {
    g.forward("gw.keysets", &g.eki, EKI_KEYSETS, body).await
}

pub fn router(gateway: Arc<Gateway>) -> Router {
    Router::new()
        .route(GW_REGISTER, post(register))
        .route(GW_CERTS, post(certs))
        .route(GW_KEYSETS, post(keysets))
        .route(GW_PEERS, post(peers))
        .with_state(gateway)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Extension;
    use common::ids::EpId;
    use common::serve::{serve_tls, Peer, HANDSHAKE_TIMEOUT};
    use common::tls;
    use proto::ep::{Device, RegisterReply};
    use proto::regional::{KeysetReply, KeysetReq, RegisterReq};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const NAME: &str = "regional.test";
    const CELL: &str = "cell-1";
    const WAIT: Duration = Duration::from_secs(3);

    struct Pki {
        ca_pem: String,
        server: (String, String),
        client: (String, String),
        ca: rcgen::Certificate,
        ca_key: KeyPair,
    }

    fn make_ca(name: &str) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, name);
        (p.self_signed(&key).unwrap(), key)
    }

    fn leaf(
        cn: &str,
        sans: Vec<String>,
        ca: &rcgen::Certificate,
        ca_key: &KeyPair,
    ) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(sans).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        let cert = p.signed_by(&key, ca, ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn pki() -> Pki {
        let (ca, ca_key) = make_ca("regional ca");
        Pki {
            ca_pem: ca.pem(),
            server: leaf(NAME, vec![NAME.into()], &ca, &ca_key),
            client: leaf(CELL, vec![], &ca, &ca_key),
            ca,
            ca_key,
        }
    }

    async fn whoami(Extension(peer): Extension<Peer>) -> axum::response::Response {
        let who = peer
            .0
            .map(|e: EpId| e.as_str().to_string())
            .unwrap_or_default();
        let reply = RegisterReply {
            ep_id: who,
            tenant: "T1".into(),
            client_cert: "C".into(),
            ca_chain: "CA".into(),
            cells: vec![],
            policy_ver: 1,
        };
        axum::Json(reply).into_response()
    }

    async fn refuse() -> axum::response::Response {
        let reply = ErrorReply::new(ErrorCode::TokenUsed, "token used");
        (StatusCode::CONFLICT, axum::Json(reply)).into_response()
    }

    async fn sets(axum::Json(req): axum::Json<KeysetReq>) -> axum::response::Response {
        let reply = KeysetReply {
            set_id: format!("set-{}", req.ep_id),
            ttl_s: req.ttl_s,
            generated_at: "g".into(),
            expires_at: "e".into(),
            keys_wrapped_cell: "c".into(),
            keys_wrapped_ep: "p".into(),
        };
        axum::Json(reply).into_response()
    }

    fn upstream_app() -> Router {
        Router::new()
            .route(RCP_REGISTER, post(whoami))
            .route(EKI_KEYSETS, post(sets))
            .route("/refuse", post(refuse))
    }

    async fn upstream(p: &Pki, strict: bool) -> SocketAddr {
        let (c, k) = (p.server.0.as_bytes(), p.server.1.as_bytes());
        let cfg = if strict {
            tls::server_config_strict(p.ca_pem.as_bytes(), c, k)
        } else {
            tls::server_config(p.ca_pem.as_bytes(), c, k)
        }
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = upstream_app();
        tokio::spawn(serve_tls(
            MODULE,
            listener,
            TlsAcceptor::from(cfg),
            app,
            HANDSHAKE_TIMEOUT,
        ));
        addr
    }

    fn mtls(addr: SocketAddr, ca_pem: &str, client: Option<&(String, String)>) -> HttpClient {
        let pair = client.map(|(c, k)| (c.as_bytes(), k.as_bytes()));
        let cfg = tls::client_config(ca_pem.as_bytes(), pair).unwrap();
        HttpClient::tls(addr, cfg, NAME, WAIT).unwrap()
    }

    async fn local(rcp: HttpClient, eki: HttpClient) -> HttpClient {
        let app = router(Arc::new(Gateway::new(rcp, eki)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        HttpClient::plain(addr, WAIT)
    }

    fn register_req() -> RegisterReq {
        RegisterReq {
            cell: CELL.into(),
            token: "t".into(),
            csr: "c".into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        }
    }

    fn keyset_req() -> KeysetReq {
        KeysetReq {
            cell: CELL.into(),
            tenant: "T1".into(),
            ep_id: "ep-0001".into(),
            count: 5,
            ttl_s: 1500,
        }
    }

    #[tokio::test]
    async fn presents_cert() {
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let gw = local(c.clone(), c).await;
        let got: RegisterReply = gw.call(GW_REGISTER, &register_req()).await.unwrap();
        assert_eq!(got.ep_id, CELL);
    }

    fn seen(kind: &str, dir: &str) -> u64 {
        common::metrics::testing::total(&[("module", MODULE), ("type", kind), ("dir", dir)])
    }

    #[tokio::test]
    async fn four_ways() {
        common::metrics::testing::handle();
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let gw = local(c.clone(), c).await;
        let before = ["in", "fwd", "fwd_reply", "reply"].map(|d| seen("gw.register", d));
        let _: RegisterReply = gw.call(GW_REGISTER, &register_req()).await.unwrap();
        let after = ["in", "fwd", "fwd_reply", "reply"].map(|d| seen("gw.register", d));
        for (b, a) in before.iter().zip(after.iter()) {
            assert!(a > b, "{before:?} {after:?}");
        }
    }

    #[tokio::test]
    async fn refused_counted() {
        common::metrics::testing::handle();
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let g = Gateway::new(c.clone(), c);
        g.forward("t.refuse", &g.rcp, "/refuse", Bytes::from_static(b"{}"))
            .await;
        let n = common::metrics::testing::total(&[
            ("type", "t.refuse"),
            ("dir", "fwd_reply"),
            ("result", "refused"),
        ]);
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn no_cert() {
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, None);
        let gw = local(c.clone(), c).await;
        let got = gw
            .call::<_, RegisterReply>(GW_REGISTER, &register_req())
            .await;
        assert_eq!(
            got.unwrap_err().into_reply().code,
            ErrorCode::UpstreamUnavailable
        );
    }

    #[tokio::test]
    async fn keys() {
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let gw = local(c.clone(), c).await;
        let got: KeysetReply = gw.call(GW_KEYSETS, &keyset_req()).await.unwrap();
        assert_eq!(got.set_id, "set-ep-0001");
        assert_eq!(got.ttl_s, 1500);
    }

    #[tokio::test]
    async fn passes_refusal() {
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let g = Gateway::new(c.clone(), c);
        let res = g
            .forward("t", &g.rcp, "/refuse", Bytes::from_static(b"{}"))
            .await;
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn down() {
        let p = pki();
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let c = mtls(dead, &p.ca_pem, Some(&p.client));
        let gw = local(c.clone(), c).await;
        let got = gw.call::<_, KeysetReply>(GW_KEYSETS, &keyset_req()).await;
        assert_eq!(
            got.unwrap_err().into_reply().code,
            ErrorCode::UpstreamUnavailable
        );
    }

    #[tokio::test]
    async fn wrong_ca() {
        let p = pki();
        let addr = upstream(&p, false).await;
        let (other, _) = make_ca("another ca");
        let c = mtls(addr, &other.pem(), Some(&p.client));
        let gw = local(c.clone(), c).await;
        let got = gw
            .call::<_, RegisterReply>(GW_REGISTER, &register_req())
            .await;
        assert_eq!(
            got.unwrap_err().into_reply().code,
            ErrorCode::UpstreamUnavailable
        );
        let _ = (&p.ca, &p.ca_key);
    }

    #[tokio::test]
    async fn junk() {
        let p = pki();
        let addr = upstream(&p, true).await;
        let c = mtls(addr, &p.ca_pem, Some(&p.client));
        let gw = local(c.clone(), c).await;
        let raw = gw.post(GW_KEYSETS, b"not json".to_vec()).await.unwrap();
        assert!(raw.status >= 400);
    }
}
