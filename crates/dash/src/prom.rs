use serde::Serialize;
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(8);

#[derive(Serialize)]
pub struct Series {
    pub name: String,
    pub points: Vec<(i64, f64)>,
}

#[derive(Serialize)]
pub struct Panel {
    pub id: &'static str,
    pub title: &'static str,
    pub unit: &'static str,
    pub series: Vec<Series>,
}

struct Q(&'static str, &'static str, Option<&'static str>);
struct Def {
    id: &'static str,
    title: &'static str,
    unit: &'static str,
    q: &'static [Q],
}

macro_rules! def {
    ($id:expr, $title:expr, $unit:expr, [$($q:expr),+ $(,)?]) => { Def { id: $id, title: $title, unit: $unit, q: &[$($q),+] } };
}

const DEFS: &[Def] = &[
    def!(
        "connections",
        "Open connections",
        "connections",
        [Q(
            "Open connections",
            r#"sum(onedome_open_connections{__J__,module="epm"})"#,
            None
        )]
    ),
    def!(
        "logins",
        "Logins per second",
        "per second",
        [Q(
            "Logins",
            r#"sum(rate(onedome_requests_total{__J__,module="epm",type="auth.answer",dir="in"}[1m]))"#,
            None
        )]
    ),
    def!(
        "logins_result",
        "Logins by result",
        "per second",
        [Q(
            "",
            r#"sum by (result)(rate(onedome_requests_total{__J__,module="epm",type="auth.answer",dir="in"}[1m]))"#,
            Some("result")
        )]
    ),
    def!(
        "keys",
        "Keys consumed per minute",
        "per minute",
        [Q(
            "Keys consumed",
            r#"sum(rate(onedome_kauth_consumed_total{__J__}[1m]))*60"#,
            None
        )]
    ),
    def!(
        "requests",
        "Requests by type",
        "per second",
        [Q(
            "",
            r#"sum by (type)(rate(onedome_requests_total{__J__,module="epm",dir="in"}[1m]))"#,
            Some("type")
        )]
    ),
    def!(
        "errors",
        "Failed requests",
        "per second",
        [Q(
            "Failed",
            r#"sum(rate(onedome_requests_total{__J__,module="epm",dir="in",result!="ok"}[1m]))"#,
            None
        )]
    ),
    def!(
        "latency",
        "Latency, 99th percentile",
        "ms",
        [
            Q(
                "Login",
                r#"max(onedome_request_seconds{__J__,module="epm",type="auth.answer",quantile="0.99"})*1000"#,
                None
            ),
            Q(
                "Key set",
                r#"max(onedome_request_seconds{__J__,module="epm",type="keyset.get",quantile="0.99"})*1000"#,
                None
            ),
            Q(
                "Policy fetch",
                r#"max(onedome_request_seconds{__J__,module="epm",type="policy.get",quantile="0.99"})*1000"#,
                None
            )
        ]
    ),
    def!(
        "gateway",
        "Gateway calls to the regional layer",
        "per second",
        [Q(
            "",
            r#"sum by (type)(rate(onedome_requests_total{__J__,module="cgw",dir="fwd"}[1m]))"#,
            Some("type")
        )]
    ),
    def!(
        "regional_replies",
        "Regional replies by result",
        "per second",
        [Q(
            "",
            r#"sum by (result)(rate(onedome_requests_total{__J__,module="cgw",dir="fwd_reply"}[1m]))"#,
            Some("result")
        )]
    ),
    def!(
        "keysets_fetched",
        "Key sets fetched from the key service",
        "per second",
        [Q(
            "Key sets",
            r#"sum(rate(onedome_requests_total{__J__,module="cgw",type="gw.keysets",dir="fwd"}[1m]))"#,
            None
        )]
    ),
    def!(
        "policy",
        "Policy service decisions",
        "per second",
        [Q(
            "",
            r#"sum by (result)(rate(onedome_requests_total{__J__,module="cpol",dir="in"}[1m]))"#,
            Some("result")
        )]
    ),
    def!(
        "policy_ack",
        "Policy acknowledgement time",
        "seconds",
        [
            Q(
                "Median",
                r#"max(onedome_policy_ack_seconds{__J__,quantile="0.5"})"#,
                None
            ),
            Q(
                "99th percentile",
                r#"max(onedome_policy_ack_seconds{__J__,quantile="0.99"})"#,
                None
            )
        ]
    ),
];

pub fn known(id: &str) -> bool {
    DEFS.iter().any(|d| d.id == id)
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

async fn get(host: &str, path: &str) -> Option<String> {
    let run = async {
        let mut s = TcpStream::connect(host).await.ok()?;
        let req = format!("GET {path} HTTP/1.0\r\nHost: prom\r\n\r\n");
        s.write_all(req.as_bytes()).await.ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).await.ok()?;
        out.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
    };
    tokio::time::timeout(WAIT, run).await.ok().flatten()
}

async fn range(
    host: &str,
    q: &str,
    start: i64,
    end: i64,
    step: i64,
) -> Vec<(String, Vec<(i64, f64)>, Value)> {
    let path = format!(
        "/api/v1/query_range?query={}&start={start}&end={end}&step={step}",
        enc(q)
    );
    let Some(body) = get(host, &path).await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&body) else {
        return Vec::new();
    };
    let Some(list) = v["data"]["result"].as_array() else {
        return Vec::new();
    };
    list.iter()
        .map(|r| {
            let pts = r["values"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|p| {
                            Some((
                                p[0].as_f64()? as i64,
                                p[1].as_str()?
                                    .parse::<f64>()
                                    .ok()
                                    .filter(|x| x.is_finite())?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            (String::new(), pts, r["metric"].clone())
        })
        .collect()
}

pub async fn panel(
    host: &str,
    job: &str,
    id: &str,
    secs: i64,
    step: i64,
    now: i64,
) -> Option<Panel> {
    let d = DEFS.iter().find(|d| d.id == id)?;
    let mut series = Vec::new();
    for Q(label, query, by) in d.q {
        for (_, points, metric) in range(
            host,
            &query.replace("__J__", &format!("job=~\"{job}\"")),
            now - secs,
            now,
            step,
        )
        .await
        {
            let name = match by {
                Some(k) => metric[*k].as_str().unwrap_or("-").to_string(),
                None => (*label).to_string(),
            };
            series.push(Series { name, points });
        }
    }
    Some(Panel {
        id: d.id,
        title: d.title,
        unit: d.unit,
        series,
    })
}
