use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::*;

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

use crate::ids::EpId;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("bad pem: {0}")]
    Pem(String),
    #[error("tls config: {0}")]
    Config(String),
    #[error("handshake: {0}")]
    Handshake(String),
}

fn certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    rustls_pemfile::certs(&mut &*pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Pem(e.to_string()))
}

fn key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    rustls_pemfile::private_key(&mut &*pem)
        .map_err(|e| TlsError::Pem(e.to_string()))?
        .ok_or_else(|| TlsError::Pem("no private key".to_string()))
}

fn roots(ca_pem: &[u8]) -> Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    for c in certs(ca_pem)? {
        store.add(c).map_err(|e| TlsError::Pem(e.to_string()))?;
    }
    Ok(store)
}

fn build_server(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    require_client: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = provider();
    let builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca_pem)?), provider.clone());
    let builder = if require_client {
        builder
    } else {
        builder.allow_unauthenticated()
    };
    let verifier = builder
        .build()
        .map_err(|e| TlsError::Config(e.to_string()))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs(cert_pem)?, key(key_pem)?)
        .map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(Arc::new(cfg))
}

pub fn server_config(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    build_server(ca_pem, cert_pem, key_pem, false)
}

pub fn server_config_strict(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    build_server(ca_pem, cert_pem, key_pem, true)
}

pub fn client_config(
    ca_pem: &[u8],
    client: Option<(&[u8], &[u8])>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = provider();
    let base = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots(ca_pem)?);
    let cfg = match client {
        Some((c, k)) => base
            .with_client_auth_cert(certs(c)?, key(k)?)
            .map_err(|e| TlsError::Config(e.to_string()))?,
        None => base.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

pub fn common_name(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = X509Certificate::from_der(cert.as_ref()).ok()?;
    let cn = parsed.subject().iter_common_name().next()?;
    cn.as_str().ok().map(str::to_string)
}

pub struct Accepted<S> {
    pub stream: TlsStream<S>,
    pub endpoint: Option<EpId>,
}

pub async fn accept<S>(acceptor: &TlsAcceptor, io: S) -> Result<Accepted<S>, TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = acceptor
        .accept(io)
        .await
        .map_err(|e| TlsError::Handshake(e.to_string()))?;
    let endpoint = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(common_name)
        .map(EpId::new);
    Ok(Accepted { stream, endpoint })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    const SERVER_NAME: &str = "epm.cell.test";
    const PING: &[u8] = b"ping";

    struct Pki {
        ca_pem: String,
        server_pem: String,
        server_key: String,
        ca: rcgen::Certificate,
        ca_key: KeyPair,
    }

    fn named(cn: &str, sans: Vec<String>) -> CertificateParams {
        let mut p = CertificateParams::new(sans).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p
    }

    fn pki() -> Pki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = named("test ca", vec![]);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server = named(SERVER_NAME, vec![SERVER_NAME.to_string()])
            .signed_by(&server_key, &ca, &ca_key)
            .unwrap();
        Pki {
            ca_pem: ca.pem(),
            server_pem: server.pem(),
            server_key: server_key.serialize_pem(),
            ca,
            ca_key,
        }
    }

    fn client_pair(p: &Pki, cn: &str) -> (String, String) {
        let k = KeyPair::generate().unwrap();
        let c = named(cn, vec![]).signed_by(&k, &p.ca, &p.ca_key).unwrap();
        (c.pem(), k.serialize_pem())
    }

    async fn round(p: &Pki, client: Option<(String, String)>) -> Option<EpId> {
        let acceptor = TlsAcceptor::from(
            server_config(
                p.ca_pem.as_bytes(),
                p.server_pem.as_bytes(),
                p.server_key.as_bytes(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut a = accept(&acceptor, io).await.unwrap();
            let mut buf = [0u8; 4];
            a.stream.read_exact(&mut buf).await.unwrap();
            a.endpoint
        });
        let cfg = client_config(
            p.ca_pem.as_bytes(),
            client.as_ref().map(|(c, k)| (c.as_bytes(), k.as_bytes())),
        )
        .unwrap();
        let io = TcpStream::connect(addr).await.unwrap();
        let mut s = TlsConnector::from(cfg)
            .connect(SERVER_NAME.try_into().unwrap(), io)
            .await
            .unwrap();
        s.write_all(PING).await.unwrap();
        s.flush().await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn server_reads_the_endpoint_id_from_the_certificate() {
        let p = pki();
        let id = round(&p, Some(client_pair(&p, "ep-0001"))).await;
        assert_eq!(id, Some(EpId::new("ep-0001")));
    }

    #[tokio::test]
    async fn a_client_without_a_certificate_is_accepted_without_an_id() {
        let p = pki();
        assert_eq!(round(&p, None).await, None);
    }

    #[tokio::test]
    async fn a_certificate_from_another_ca_is_refused() {
        let p = pki();
        let other = pki();
        let acceptor = TlsAcceptor::from(
            server_config(
                p.ca_pem.as_bytes(),
                p.server_pem.as_bytes(),
                p.server_key.as_bytes(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            accept(&acceptor, io).await.is_err()
        });
        let (c, k) = client_pair(&other, "ep-evil");
        let cfg = client_config(p.ca_pem.as_bytes(), Some((c.as_bytes(), k.as_bytes()))).unwrap();
        let io = TcpStream::connect(addr).await.unwrap();
        let _ = TlsConnector::from(cfg)
            .connect(SERVER_NAME.try_into().unwrap(), io)
            .await;
        assert!(server.await.unwrap());
    }

    #[test]
    fn bad_pem_is_an_error() {
        assert!(server_config(b"x", b"y", b"z").is_err());
    }
}
