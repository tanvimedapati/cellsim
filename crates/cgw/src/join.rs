use common::client::HttpClient;
use proto::regional::{CellInfo, RCP_CELLS};
use std::time::Duration;

pub async fn keep_joined(rcp: HttpClient, info: CellInfo, every: Duration) {
    loop {
        let sent: Result<CellInfo, _> = rcp.call(RCP_CELLS, &info).await;
        if let Err(e) = sent {
            eprintln!("cell join failed: {:?}", e.into_reply());
        }
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    const EVERY: Duration = Duration::from_millis(30);
    const WAIT: Duration = Duration::from_secs(2);

    type Seen = Arc<Mutex<Vec<CellInfo>>>;

    async fn take(State(s): State<Seen>, Json(i): Json<CellInfo>) -> Json<CellInfo> {
        s.lock().unwrap().push(i.clone());
        Json(i)
    }

    fn info() -> CellInfo {
        CellInfo {
            cell: "cell-1".into(),
            tenants: vec!["t1".into()],
            control: "127.0.0.1:1".into(),
        }
    }

    async fn region(at: Option<std::net::SocketAddr>) -> (std::net::SocketAddr, Seen) {
        let seen = Seen::default();
        let app = Router::new()
            .route(RCP_CELLS, post(take))
            .with_state(seen.clone());
        let listener =
            tokio::net::TcpListener::bind(at.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr, seen)
    }

    async fn until(seen: &Seen, n: usize) {
        let end = tokio::time::Instant::now() + WAIT;
        while seen.lock().unwrap().len() < n && tokio::time::Instant::now() < end {
            tokio::time::sleep(EVERY).await;
        }
    }

    #[tokio::test]
    async fn repeats() {
        let (addr, seen) = region(None).await;
        tokio::spawn(keep_joined(HttpClient::plain(addr, WAIT), info(), EVERY));
        until(&seen, 3).await;
        let got = seen.lock().unwrap();
        assert!(got.len() >= 3);
        assert_eq!(got[0], info());
    }

    #[tokio::test]
    async fn waits_for_region() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        tokio::spawn(keep_joined(HttpClient::plain(addr, WAIT), info(), EVERY));
        tokio::time::sleep(EVERY * 3).await;
        let (_, seen) = region(Some(addr)).await;
        until(&seen, 1).await;
        assert!(!seen.lock().unwrap().is_empty());
    }
}
