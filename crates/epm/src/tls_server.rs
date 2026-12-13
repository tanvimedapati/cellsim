use crate::push::Registry;
use crate::regional::RegionalClient;
use crate::register::RegisterHandler;
use crate::server::router;
use crate::session::{Handler, MODULE};
use crate::ws::ep_router_with;
use axum::Router;
use common::serve::serve_tls;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub use common::serve::HANDSHAKE_TIMEOUT;

pub fn app<R, H>(reg: Arc<RegisterHandler<R>>, handler: Arc<H>) -> Router
where
    R: RegionalClient + Send + Sync + 'static,
    H: Handler + Send + Sync + 'static,
{
    app_with(reg, handler, Registry::default())
}

pub fn app_with<R, H>(reg: Arc<RegisterHandler<R>>, handler: Arc<H>, registry: Registry) -> Router
where
    R: RegionalClient + Send + Sync + 'static,
    H: Handler + Send + Sync + 'static,
{
    router(reg).merge(ep_router_with(handler, registry))
}

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    handshake_timeout: Duration,
) {
    serve_tls(MODULE, listener, acceptor, app, handshake_timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regional::RegionalClient;
    use common::ids::EpId;
    use common::tls;
    use futures_util::{SinkExt, StreamExt};
    use proto::ep::{Device, EpReply, EpRequest, RegisterReply, RegisterRequest};
    use proto::error::{ErrorCode, ErrorReply};
    use proto::regional::{KeysetReply, KeysetReq, RegisterReq};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::Message as Wire;

    const SERVER_NAME: &str = "epm.cell.test";
    const WAIT: Duration = Duration::from_secs(3);
    const SHORT_HANDSHAKE: Duration = Duration::from_millis(300);
    const PING: &str = r#"{"v":1,"t":"ping","id":"a1","ts":1,"b":{"tunnels":0,"policy_ver":7}}"#;

    struct Who;

    impl Handler for Who {
        async fn handle(&self, ep: &EpId, _req: EpRequest) -> EpReply {
            EpReply::Error(ErrorReply::new(ErrorCode::NoGrant, ep.as_str()))
        }
    }

    struct Fixed;

    impl RegionalClient for Fixed {
        async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
            Ok(RegisterReply {
                ep_id: "ep-0001".into(),
                tenant: "T1".into(),
                client_cert: req.csr.clone(),
                ca_chain: "CA".into(),
                cells: vec![req.cell.clone()],
                policy_ver: 1,
            })
        }

        async fn keyset(&self, _req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
            Err(ErrorReply::new(ErrorCode::UpstreamUnavailable, "unused"))
        }
    }

    struct Pki {
        ca_pem: String,
        server: (String, String),
        ca: rcgen::Certificate,
        ca_key: KeyPair,
    }

    fn ca(name: &str) -> (rcgen::Certificate, KeyPair) {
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
        let (ca, ca_key) = ca("cell test ca");
        let server = leaf(SERVER_NAME, vec![SERVER_NAME.into()], &ca, &ca_key);
        Pki {
            ca_pem: ca.pem(),
            server,
            ca,
            ca_key,
        }
    }

    async fn start(pki: &Pki, timeout: Duration) -> SocketAddr {
        let cfg = tls::server_config(
            pki.ca_pem.as_bytes(),
            pki.server.0.as_bytes(),
            pki.server.1.as_bytes(),
        )
        .unwrap();
        let reg = Arc::new(RegisterHandler::new(Fixed, "cell-1"));
        let app = app(reg, Arc::new(Who));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, TlsAcceptor::from(cfg), app, timeout));
        addr
    }

    async fn dial_tls(
        addr: SocketAddr,
        ca_pem: &str,
        client: Option<(&str, &str)>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let pair = client.map(|(c, k)| (c.as_bytes(), k.as_bytes()));
        let cfg = tls::client_config(ca_pem.as_bytes(), pair).unwrap();
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        TlsConnector::from(cfg).connect(name, tcp).await
    }

    fn body() -> String {
        let q = RegisterRequest {
            token: "tok".into(),
            csr: "CSR".into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        };
        serde_json::to_string(&q).unwrap()
    }

    #[tokio::test]
    async fn register() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        let mut s = dial_tls(addr, &p.ca_pem, None).await.unwrap();
        let b = body();
        let req = format!(
            "POST /v1/register HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(WAIT, s.read_to_string(&mut out)).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.contains("ep-0001"), "{out}");
    }

    async fn upgrade(
        addr: SocketAddr,
        ca_pem: &str,
        client: Option<(&str, &str)>,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
        WsError,
    > {
        let tls = dial_tls(addr, ca_pem, client).await.map_err(WsError::Io)?;
        let url = format!("wss://{SERVER_NAME}/v1/ep");
        tokio_tungstenite::client_async(url, tls)
            .await
            .map(|(c, _)| c)
    }

    #[tokio::test]
    async fn no_cert() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        match upgrade(addr, &p.ca_pem, None).await {
            Err(WsError::Http(res)) => assert_eq!(res.status(), 401),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn named() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        let (c, k) = leaf("ep-0007", vec![], &p.ca, &p.ca_key);
        let mut ws = upgrade(addr, &p.ca_pem, Some((&c, &k))).await.unwrap();
        ws.send(Wire::Text(PING.into())).await.unwrap();
        let got = tokio::time::timeout(WAIT, ws.next()).await.unwrap();
        let Some(Ok(Wire::Text(t))) = got else {
            panic!("no reply")
        };
        assert!(t.as_str().contains("ep-0007"), "{}", t.as_str());
    }

    #[tokio::test]
    async fn two_names() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        let mut seen = Vec::new();
        for name in ["ep-0001", "ep-0002"] {
            let (c, k) = leaf(name, vec![], &p.ca, &p.ca_key);
            let mut ws = upgrade(addr, &p.ca_pem, Some((&c, &k))).await.unwrap();
            ws.send(Wire::Text(PING.into())).await.unwrap();
            if let Some(Ok(Wire::Text(t))) = tokio::time::timeout(WAIT, ws.next()).await.unwrap() {
                seen.push(t.as_str().contains(name));
            }
        }
        assert_eq!(seen, vec![true, true]);
    }

    #[tokio::test]
    async fn foreign() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        let (other, other_key) = ca("another ca");
        let (c, k) = leaf("ep-0007", vec![], &other, &other_key);
        let got = upgrade(addr, &p.ca_pem, Some((&c, &k))).await;
        assert!(got.is_err());
    }

    #[tokio::test]
    async fn plain() {
        let p = pki();
        let addr = start(&p, HANDSHAKE_TIMEOUT).await;
        let mut raw = TcpStream::connect(addr).await.unwrap();
        raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(WAIT, raw.read_to_end(&mut buf)).await;
        assert!(!buf.starts_with(b"HTTP/1.1 200"));
        let (c, k) = leaf("ep-0007", vec![], &p.ca, &p.ca_key);
        assert!(upgrade(addr, &p.ca_pem, Some((&c, &k))).await.is_ok());
    }

    #[tokio::test]
    async fn idle() {
        let p = pki();
        let addr = start(&p, SHORT_HANDSHAKE).await;
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(WAIT, raw.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(n, Ok(0) | Err(_)));
    }
}
