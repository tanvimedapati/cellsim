use serde::Serialize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const REQUEST: &str = "GET /metrics HTTP/1.0\r\nHost: probe\r\n\r\n";

#[derive(Debug, Clone, Serialize)]
pub struct Part {
    pub name: String,
    pub up: bool,
    pub connections: Option<f64>,
    pub requests: Option<f64>,
}

async fn fetch(host: &str, port: u16, wait: Duration) -> Option<String> {
    let run = async {
        let mut s = TcpStream::connect((host, port)).await.ok()?;
        s.write_all(REQUEST.as_bytes()).await.ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).await.ok()?;
        Some(out)
    };
    tokio::time::timeout(wait, run).await.ok().flatten()
}

fn sum(text: &str, name: &str) -> Option<f64> {
    let mut total = None;
    for line in text.lines().filter(|l| l.starts_with(name)) {
        let rest = &line[name.len()..];
        if !(rest.starts_with(' ') || rest.starts_with('{')) {
            continue;
        }
        if let Some(v) = line.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()) {
            *total.get_or_insert(0.0) += v;
        }
    }
    total
}

pub async fn part(name: &str, host: &str, port: u16, wait: Duration) -> Part {
    let text = fetch(host, port, wait).await;
    Part {
        name: name.to_string(),
        up: text.is_some(),
        connections: text
            .as_deref()
            .and_then(|t| sum(t, common::metrics::OPEN_CONNECTIONS)),
        requests: text
            .as_deref()
            .and_then(|t| sum(t, common::metrics::REQUESTS_TOTAL)),
    }
}
