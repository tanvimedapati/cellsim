//tell the cell
//author : tanvi medapati
use common::client::{CallFailure, HttpClient};
use proto::error::ErrorCode;
use proto::regional::{CellInfo, ControlAck, ControlKind, ControlMsg};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub use proto::regional::CELL_CONTROL as CONTROL_PATH;

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("cell unreachable")]
    Down,
    #[error("no cell for the tenant")]
    NoCell,
    #[error("bad control address")]
    Address,
    #[error("no such cell in this region")]
    UnknownCell,
    #[error("bad tenant name")]
    BadName,
    #[error("could not save the assignments: {0}")]
    Store(String),
}

pub trait Control: Send + Sync {
    fn send(
        &self,
        kind: ControlKind,
        tenant: &str,
        cell: Option<&str>,
        ep_id: Option<&str>,
        ver: Option<u64>,
    ) -> Result<(), ControlError>;

    fn serves(&self, _tenant: &str, _cell: &str) -> bool {
        true
    }

    fn join(&self, _info: &CellInfo) -> Result<(), ControlError> {
        Ok(())
    }

    fn cells(&self) -> Vec<CellInfo> {
        Vec::new()
    }

    fn silent(&self) -> Vec<String> {
        Vec::new()
    }

    fn known(&self, _tenant: &str) -> bool {
        true
    }

    fn assign(&self, _tenant: &str, _cell: &str) -> Result<(), ControlError> {
        Ok(())
    }

    fn unassign(&self, _tenant: &str) -> Result<bool, ControlError> {
        Ok(false)
    }

    fn assigned(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

pub struct NullControl;

impl Control for NullControl {
    fn send(
        &self,
        _kind: ControlKind,
        _tenant: &str,
        _cell: Option<&str>,
        _ep_id: Option<&str>,
        _ver: Option<u64>,
    ) -> Result<(), ControlError> {
        Ok(())
    }
}

pub struct ControlSender {
    queue: mpsc::UnboundedSender<ControlMsg>,
    seq: AtomicU64,
}

fn worth_retrying(f: &CallFailure) -> bool {
    match f {
        CallFailure::Transport(_) => true,
        CallFailure::Remote(r) => r.code == ErrorCode::UpstreamUnavailable,
    }
}

async fn deliver(client: HttpClient, retry: Duration, mut rx: mpsc::UnboundedReceiver<ControlMsg>) {
    while let Some(msg) = rx.recv().await {
        loop {
            let out: Result<ControlAck, CallFailure> = client.call(CONTROL_PATH, &msg).await;
            match out {
                Err(f) if worth_retrying(&f) => tokio::time::sleep(retry).await,
                _ => break,
            }
        }
    }
}

impl ControlSender {
    pub fn start(client: HttpClient, retry: Duration, first_seq: u64) -> Arc<Self> {
        let (queue, rx) = mpsc::unbounded_channel();
        tokio::spawn(deliver(client, retry, rx));
        Arc::new(Self {
            queue,
            seq: AtomicU64::new(first_seq),
        })
    }
}

impl Control for Arc<ControlSender> {
    fn send(
        &self,
        kind: ControlKind,
        tenant: &str,
        _cell: Option<&str>,
        ep_id: Option<&str>,
        ver: Option<u64>,
    ) -> Result<(), ControlError> {
        let msg = ControlMsg {
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            kind,
            tenant: tenant.into(),
            ep_id: ep_id.map(String::from),
            ver,
        };
        self.queue.send(msg).map_err(|_| ControlError::Down)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use axum::{Json, Router};
    use proto::error::ErrorReply;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    const RETRY: Duration = Duration::from_millis(20);
    const WAIT: Duration = Duration::from_secs(2);
    const FIRST: u64 = 100;

    #[derive(Default)]
    struct Cell {
        got: Mutex<Vec<ControlMsg>>,
        fail_first: AtomicU64,
    }

    async fn receive(State(c): State<Arc<Cell>>, Json(m): Json<ControlMsg>) -> Response {
        if c.fail_first.load(Ordering::Relaxed) > 0 {
            c.fail_first.fetch_sub(1, Ordering::Relaxed);
            let why = ErrorReply::new(ErrorCode::UpstreamUnavailable, "busy");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(why)).into_response();
        }
        let ack = ControlAck {
            ack: m.seq,
            applied_at: 0,
        };
        c.got.lock().unwrap().push(m);
        Json(ack).into_response()
    }

    async fn cell(fail_first: u64) -> (SocketAddr, Arc<Cell>) {
        let c = Arc::new(Cell::default());
        c.fail_first.store(fail_first, Ordering::Relaxed);
        let app = Router::new()
            .route(CONTROL_PATH, post(receive))
            .with_state(c.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr, c)
    }

    async fn arrived(c: &Cell, n: usize) {
        let until = tokio::time::Instant::now() + WAIT;
        while c.got.lock().unwrap().len() < n && tokio::time::Instant::now() < until {
            tokio::time::sleep(RETRY).await;
        }
    }

    fn sender(addr: SocketAddr) -> Arc<ControlSender> {
        ControlSender::start(HttpClient::plain(addr, WAIT), RETRY, FIRST)
    }

    #[tokio::test]
    async fn ordered() {
        let (addr, c) = cell(0).await;
        let s = sender(addr);
        s.send(ControlKind::PolicyChanged, "T1", None, None, Some(2))
            .unwrap();
        s.send(ControlKind::Suspend, "T1", None, Some("ep-1"), None)
            .unwrap();
        s.send(ControlKind::Resume, "T1", None, Some("ep-1"), None)
            .unwrap();
        arrived(&c, 3).await;
        let got = c.got.lock().unwrap();
        let seqs: Vec<u64> = got.iter().map(|m| m.seq).collect();
        assert_eq!(seqs, vec![FIRST, FIRST + 1, FIRST + 2]);
        assert_eq!(got[0].ver, Some(2));
        assert_eq!(got[1].ep_id.as_deref(), Some("ep-1"));
        assert_eq!(got[2].kind, ControlKind::Resume);
    }

    #[tokio::test]
    async fn retried() {
        let (addr, c) = cell(3).await;
        let s = sender(addr);
        s.send(ControlKind::Suspend, "T1", None, Some("ep-1"), None)
            .unwrap();
        arrived(&c, 1).await;
        assert_eq!(c.got.lock().unwrap().len(), 1);
        assert_eq!(c.fail_first.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn waits() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let s = sender(addr);
        s.send(ControlKind::Suspend, "T1", None, Some("ep-1"), None)
            .unwrap();
        tokio::time::sleep(RETRY * 3).await;
        let c = Arc::new(Cell::default());
        let app = Router::new()
            .route(CONTROL_PATH, post(receive))
            .with_state(c.clone());
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        arrived(&c, 1).await;
        assert_eq!(c.got.lock().unwrap().len(), 1);
    }
}
