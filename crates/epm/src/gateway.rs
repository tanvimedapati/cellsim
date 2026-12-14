use crate::regional::RegionalClient;
use common::client::HttpClient;
use common::metrics::{result_of, Dir, Meter};
use proto::ep::RegisterReply;
use proto::error::ErrorReply;
use proto::regional::{
    CertReply, CertReq, KeysetReply, KeysetReq, PeerInfo, PeerReq, RegisterReq, GW_CERTS,
    GW_KEYSETS, GW_PEERS, GW_REGISTER,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Instant;

const REGISTER: &str = "register";
const KEYSET: &str = "keyset";
const CERT: &str = "cert";
const PEER: &str = "peer";

pub struct GatewayClient {
    http: HttpClient,
    meter: Meter,
}

impl GatewayClient {
    pub fn new(http: HttpClient) -> Self {
        Self {
            http,
            meter: Meter::new(crate::session::MODULE),
        }
    }

    async fn forward<Q: Serialize, A: DeserializeOwned>(
        &self,
        kind: &'static str,
        path: &str,
        req: &Q,
    ) -> Result<A, ErrorReply> {
        self.meter.request(kind, Dir::Fwd, common::metrics::OK);
        let started = Instant::now();
        let out = self.http.call(path, req).await.map_err(|f| f.into_reply());
        self.meter
            .request(kind, Dir::FwdReply, result_of(out.is_ok()));
        self.meter.timed(kind, started.elapsed());
        out
    }
}

impl RegionalClient for GatewayClient {
    async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
        self.forward(REGISTER, GW_REGISTER, req).await
    }

    async fn keyset(&self, req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
        self.forward(KEYSET, GW_KEYSETS, req).await
    }

    async fn peer(&self, req: &PeerReq) -> Result<PeerInfo, ErrorReply> {
        self.forward(PEER, GW_PEERS, req).await
    }

    async fn cert(&self, req: &CertReq) -> Result<CertReply, ErrorReply> {
        self.forward(CERT, GW_CERTS, req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use proto::ep::Device;
    use proto::error::ErrorCode;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;

    const WAIT: Duration = Duration::from_secs(3);

    async fn ok_set(Json(r): Json<KeysetReq>) -> impl IntoResponse {
        Json(KeysetReply {
            set_id: format!("set-{}", r.ep_id),
            ttl_s: r.ttl_s,
            generated_at: "g".into(),
            expires_at: "e".into(),
            keys_wrapped_cell: "c".into(),
            keys_wrapped_ep: "p".into(),
        })
    }

    async fn no_reg() -> impl IntoResponse {
        let e = ErrorReply::new(ErrorCode::TokenUsed, "used");
        (StatusCode::CONFLICT, Json(e))
    }

    async fn serve_app() -> SocketAddr {
        let app = Router::new()
            .route(GW_KEYSETS, post(ok_set))
            .route(GW_REGISTER, post(no_reg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await });
        addr
    }

    fn client(addr: SocketAddr) -> GatewayClient {
        GatewayClient::new(HttpClient::plain(addr, WAIT))
    }

    fn set_req() -> KeysetReq {
        KeysetReq {
            cell: "cell-1".into(),
            tenant: "T1".into(),
            ep_id: "ep-0001".into(),
            count: 5,
            ttl_s: 1500,
        }
    }

    fn reg_req() -> RegisterReq {
        RegisterReq {
            cell: "cell-1".into(),
            token: "t".into(),
            csr: "c".into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        }
    }

    #[tokio::test]
    async fn keys() {
        let c = client(serve_app().await);
        let got = c.keyset(&set_req()).await.unwrap();
        assert_eq!(got.set_id, "set-ep-0001");
    }

    #[tokio::test]
    async fn counted() {
        common::metrics::testing::handle();
        let count = |dir: &str| {
            common::metrics::testing::total(&[("module", "epm"), ("type", "keyset"), ("dir", dir)])
        };
        let (a, b) = (count("fwd"), count("fwd_reply"));
        let c = client(serve_app().await);
        c.keyset(&set_req()).await.unwrap();
        assert!(count("fwd") > a);
        assert!(count("fwd_reply") > b);
    }

    #[tokio::test]
    async fn refused() {
        let c = client(serve_app().await);
        let got = c.register(&reg_req()).await.unwrap_err();
        assert_eq!(got.code, ErrorCode::TokenUsed);
    }

    #[tokio::test]
    async fn down() {
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let got = client(dead).keyset(&set_req()).await.unwrap_err();
        assert_eq!(got.code, ErrorCode::UpstreamUnavailable);
    }
}
