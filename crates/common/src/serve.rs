use crate::ids::EpId;
use crate::metrics::{Dir, Meter};
use crate::tls;
use axum::body::Body;
use axum::extract::Extension;
use axum::http::Request;
use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Clone, Debug)]
pub struct Peer(pub Option<EpId>);

pub async fn serve_tls(
    module: &'static str,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    handshake_timeout: Duration,
) {
    let meter = Meter::new(module);
    loop {
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(_) => {
                meter.request("tls.accept", Dir::In, "error");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let (acceptor, app, meter) = (acceptor.clone(), app.clone(), Meter::new(module));
        tokio::spawn(async move {
            if connection(tcp, acceptor, app, handshake_timeout)
                .await
                .is_err()
            {
                meter.request("tls.connection", Dir::In, "failed");
            }
        });
    }
}

async fn connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    app: Router,
    handshake_timeout: Duration,
) -> Result<(), String> {
    let accepted = tokio::time::timeout(handshake_timeout, tls::accept(&acceptor, tcp))
        .await
        .map_err(|_| "handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let app = app.layer(Extension(Peer(accepted.endpoint)));
    let svc = service_fn(move |req: Request<Incoming>| app.clone().oneshot(req.map(Body::new)));
    http1::Builder::new()
        .serve_connection(TokioIo::new(accepted.stream), svc)
        .with_upgrades()
        .await
        .map_err(|e| e.to_string())
}
