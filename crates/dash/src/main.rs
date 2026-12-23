mod auth;
mod global;
mod http;
mod probe;
mod prom;
mod resize;
mod trace;

use auth::{gate, Gate, Need, Refused, Sessions, User, Who};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use common::config::Settings;
use proto::admin::PolicyChange;
use proto::policy::{AuthRules, KeyRules, PeerRule, PolicyBundle};
use scenarios::admin::Admin;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FLEETD_TOKEN_ENV: &str = "FLEETD_TOKEN";
const DB_HOST: &str = "127.0.0.1";
const MAX_POOL: u32 = 4;
const JSON: &str = "application/json";
const MIN_STEP_S: i64 = 5;
const TARGET_POINTS: i64 = 700;
const ALL: &str = "all";
const ADMIN_EVENT: &str = "admin.";
const DEFAULT_GROUP: &str = "staff";
const MAX_ACTION: i64 = 5000;
const NAME_MAX: usize = 40;
const EPM_NET: u8 = 1;
macro_rules! made {
    () => {
        "ver > 1"
    };
}
const HISTORY: usize = 20;
const DRAIN_S: u64 = 3;
const LOCAL: &str = "127.0.0.1";
const KEEPALIVE_S: RangeInclusive<u64> = 5..=3600;
const OFFLINE_S: RangeInclusive<u64> = 60..=86400;
const MAX_FAILURES: RangeInclusive<u32> = 1..=20;
const KEY_TTL_S: RangeInclusive<u64> = 60..=86400;
const DELETE_TENANT: [&str; 5] = [
    "DELETE FROM kauth WHERE set_id IN (SELECT s.set_id FROM key_sets s JOIN endpoints e USING (ep_id) WHERE e.tenant = $1)",
    "DELETE FROM key_sets WHERE ep_id IN (SELECT ep_id FROM endpoints WHERE tenant = $1)",
    "DELETE FROM audit WHERE ep_id IN (SELECT ep_id FROM endpoints WHERE tenant = $1)",
    "DELETE FROM endpoints WHERE tenant = $1",
    "DELETE FROM policy_bundles WHERE tenant = $1",
];
const SKIP_FIELDS: [&str; 2] = ["ver", "issued_at"];

#[derive(Deserialize)]
struct DashCfg {
    listen: String,
    prometheus: String,
    fleetd: String,
    fleetd_token: String,
    session_ttl_s: u64,
    page_size: i64,
    low_keys_below: i64,
    recent_window_s: i64,
    probe_timeout_ms: u64,
    max_range_s: i64,
    default_range_s: i64,
    event_bucket_s: i64,
    token_ttl_s: u64,
    global: Option<global::GlobalCfg>,
    resize: Option<resize::ResizeCfg>,
}

#[derive(Deserialize)]
struct CellCfg {
    name: String,
    id: String,
    sim: String,
    size: String,
    capacity: i64,
}

#[derive(Deserialize)]
struct DashFile {
    dash: DashCfg,
    cell: Vec<CellCfg>,
    user: Vec<User>,
    #[serde(default)]
    size: Vec<resize::SizeCfg>,
}

struct Cell {
    name: String,
    id: String,
    config: String,
    live: std::sync::RwLock<resize::Live>,
    sim: Settings,
    pool: PgPool,
    region: Option<String>,
}

impl Cell {
    fn size(&self) -> String {
        self.live
            .read()
            .map_or_else(|e| e.into_inner().size.clone(), |l| l.size.clone())
    }

    fn capacity(&self) -> i64 {
        self.live
            .read()
            .map_or_else(|e| e.into_inner().capacity, |l| l.capacity)
    }

    fn instances(&self) -> u8 {
        self.live
            .read()
            .map_or_else(|e| e.into_inner().instances, |l| l.instances)
    }

    fn set_live(&self, to: &resize::SizeCfg) {
        let mut l = self.live.write().unwrap_or_else(|e| e.into_inner());
        *l = resize::Live {
            size: to.name.clone(),
            capacity: to.capacity,
            instances: to.instances,
        };
    }
}

struct App {
    cells: Vec<Cell>,
    sizes: Vec<resize::SizeCfg>,
    jobs: std::sync::Mutex<BTreeMap<String, resize::Job>>,
    saved: std::sync::Mutex<resize::Saved>,
    global: Option<global::Global>,
    cfg: DashCfg,
    sessions: Arc<Sessions>,
}

type Shared = Arc<App>;
type Reply = Result<Response, StatusCode>;
type Fail = (StatusCode, String);

fn raw(text: String) -> Response {
    ([(header::CONTENT_TYPE, JSON)], text).into_response()
}

fn fail<E: std::fmt::Display>(e: E) -> StatusCode {
    eprintln!("dash: {e}");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn refuse<E: std::fmt::Display>(code: StatusCode, e: E) -> Fail {
    (code, e.to_string())
}

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn run_sql(
    pool: &PgPool,
    sql: &str,
    strs: &[&str],
    nums: &[i64],
) -> Result<String, StatusCode> {
    let mut q = sqlx::query(sql);
    for s in strs {
        q = q.bind((*s).to_string());
    }
    for n in nums {
        q = q.bind(*n);
    }
    q.fetch_one(pool)
        .await
        .map_err(fail)?
        .try_get::<String, _>(0)
        .map_err(fail)
}

async fn rows(pool: &PgPool, sql: &str, strs: &[&str], nums: &[i64]) -> Result<String, StatusCode> {
    run_sql(
        pool,
        &format!("SELECT coalesce(json_agg(t), '[]'::json)::text FROM ({sql}) t"),
        strs,
        nums,
    )
    .await
}

async fn one(pool: &PgPool, sql: &str, strs: &[&str], nums: &[i64]) -> Result<String, StatusCode> {
    run_sql(
        pool,
        &format!("SELECT row_to_json(t)::text FROM ({sql}) t"),
        strs,
        nums,
    )
    .await
}

async fn rows_v(
    pool: &PgPool,
    sql: &str,
    strs: &[&str],
    nums: &[i64],
) -> Result<Vec<Value>, StatusCode> {
    let v: Value = serde_json::from_str(&rows(pool, sql, strs, nums).await?).map_err(fail)?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

async fn one_v(pool: &PgPool, sql: &str, strs: &[&str], nums: &[i64]) -> Result<Value, StatusCode> {
    serde_json::from_str(&one(pool, sql, strs, nums).await?).map_err(fail)
}

async fn paged(
    pool: &PgPool,
    select: &str,
    from: &str,
    order: &str,
    strs: &[&str],
    offset: i64,
    limit: i64,
) -> Reply {
    let total = one_v(
        pool,
        &format!("SELECT count(*)::bigint AS n {from}"),
        strs,
        &[],
    )
    .await?;
    let list = rows(
        pool,
        &format!(
            "SELECT {select} {from} ORDER BY {order} LIMIT {limit} OFFSET {}",
            offset.max(0)
        ),
        strs,
        &[],
    )
    .await?;
    Ok(raw(format!(
        r#"{{"total":{},"limit":{limit},"offset":{},"rows":{list}}}"#,
        total["n"],
        offset.max(0)
    )))
}

impl App {
    fn cell(&self, name: &str) -> Option<&Cell> {
        self.cells.iter().find(|c| c.name == name)
    }

    fn pick(&self, name: Option<&str>) -> Vec<&Cell> {
        match name.filter(|n| !n.is_empty() && *n != ALL) {
            Some(n) => self.cell(n).into_iter().collect(),
            None => self.cells.iter().collect(),
        }
    }

    fn first(&self, name: Option<&str>) -> Result<&Cell, StatusCode> {
        self.pick(name)
            .into_iter()
            .next()
            .ok_or(StatusCode::NOT_FOUND)
    }

    async fn cell_of(&self, tenant: &str) -> Option<&Cell> {
        for c in &self.cells {
            let sql = concat!(
                "SELECT (EXISTS (SELECT 1 FROM policy_bundles WHERE tenant = $1 AND ",
                made!(),
                ") OR EXISTS (SELECT 1 FROM endpoints WHERE tenant = $1))::text"
            );
            if let Ok(r) = sqlx::query(sql).bind(tenant).fetch_one(&c.pool).await {
                if r.try_get::<String, _>(0).is_ok_and(|v| v == "true") {
                    return Some(c);
                }
            }
        }
        None
    }

    async fn fleet_list(&self) -> Result<Vec<Value>, String> {
        let (code, text) = http::call(
            &self.cfg.fleetd,
            "GET",
            "/fleets",
            &self.cfg.fleetd_token,
            None,
        )
        .await?;
        if code != 200 {
            return Err(format!("fleet agent said {code}"));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(v["fleets"].as_array().cloned().unwrap_or_default())
    }

    async fn committed(&self, c: &Cell) -> i64 {
        let stored = one_v(
            &c.pool,
            "SELECT count(*)::bigint AS n FROM endpoints",
            &[],
            &[],
        )
        .await
        .map_or(0, |v| v["n"].as_i64().unwrap_or(0));
        let planned: i64 = self
            .fleet_list()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|f| {
                f["alive"].as_bool() == Some(true)
                    && f["info"]["cell"].as_str() == Some(c.id.as_str())
            })
            .map(|f| f["info"]["count"].as_i64().unwrap_or(0))
            .sum();
        stored.max(planned)
    }

    fn job(&self, cell: Option<&str>) -> String {
        match cell.filter(|c| !c.is_empty() && *c != ALL) {
            Some(c) => format!("cell-{}", self.cell(c).map_or(c, |x| x.id.as_str())),
            None => "cell-.*".to_string(),
        }
    }
}

#[derive(Deserialize)]
struct Login {
    user: String,
    password: String,
    console: String,
}

async fn login(State(a): State<Shared>, Json(b): Json<Login>) -> Reply {
    let (token, who) = a
        .sessions
        .login(&b.user, &b.password, &b.console)
        .map_err(|e| match e {
            Refused::Wrong => StatusCode::UNAUTHORIZED,
            Refused::Locked(_) => StatusCode::TOO_MANY_REQUESTS,
        })?;
    Ok(
        Json(json!({"token": token, "name": who.name, "role": who.role, "tenant": who.tenant}))
            .into_response(),
    )
}

async fn me(Extension(w): Extension<Who>) -> Json<Value> {
    Json(json!({"name": w.name, "role": w.role, "tenant": w.tenant}))
}

async fn health(a: &App, c: &Cell) -> Vec<probe::Part> {
    let p = &c.sim.ports;
    let wait = Duration::from_millis(a.cfg.probe_timeout_ms);
    let local = "127.0.0.1".to_string();
    let n = c.instances();
    let mut list: Vec<(String, String, u16)> = Vec::new();
    if n > 1 {
        for i in 1..=n {
            list.push((
                format!("epm-{i}"),
                format!("127.0.{EPM_NET}.{i}"),
                p.metrics_epm,
            ));
        }
    } else {
        list.push(("epm".into(), c.sim.run.epm_host.to_string(), p.metrics_epm));
    }
    let home = c.sim.home.as_deref().map_or(p, |h| &h.ports);
    let at = c
        .region
        .as_deref()
        .map_or(String::new(), |r| format!(" ({r})"));
    for (name, port) in [
        ("cgw".to_string(), p.metrics_cgw),
        ("cpol".to_string(), p.metrics_cpol),
        (format!("rcp-stub{at}"), home.metrics_rcp),
        (format!("eki-stub{at}"), home.metrics_eki),
    ] {
        list.push((name, local.clone(), port));
    }
    let mut out = Vec::new();
    for (name, host, port) in list {
        out.push(probe::part(&name, &host, port, wait).await);
    }
    out.push(probe::Part {
        name: "postgres".into(),
        up: sqlx::query("SELECT 1").fetch_one(&c.pool).await.is_ok(),
        connections: None,
        requests: None,
    });
    out
}

#[derive(Deserialize, Default)]
struct Win {
    secs: Option<i64>,
    ids: Option<String>,
    offset: Option<i64>,
    status: Option<String>,
    event: Option<String>,
    cell: Option<String>,
    tenant: Option<String>,
}

fn secs_of(a: &App, q: &Win) -> i64 {
    q.secs
        .unwrap_or(a.cfg.default_range_s)
        .clamp(60, a.cfg.max_range_s)
}

async fn series(a: &App, q: &Win) -> Reply {
    let secs = secs_of(a, q);
    let step = ((secs / TARGET_POINTS) / MIN_STEP_S + 1) * MIN_STEP_S;
    let now = now_s();
    let job = a.job(q.cell.as_deref());
    let mut panels = Vec::new();
    for id in q
        .ids
        .as_deref()
        .unwrap_or("")
        .split(',')
        .filter(|i| prom::known(i))
    {
        if let Some(p) = prom::panel(&a.cfg.prometheus, &job, id, secs, step, now).await {
            panels.push(p);
        }
    }
    Ok(Json(json!({"now": now, "secs": secs, "step": step, "panels": panels})).into_response())
}

async fn events(a: &App, cells: &[&Cell], tenant: &str, secs: i64) -> Reply {
    let bucket = a.cfg.event_bucket_s;
    let sql = "SELECT (floor(extract(epoch from a.ts)/$2::bigint)*$2::bigint)::bigint AS ts, a.event, count(*)::bigint AS n FROM audit a LEFT JOIN endpoints e USING (ep_id) WHERE a.ts > now() - make_interval(secs => ($3::bigint)::int) AND ($1 = '' OR e.tenant = $1) GROUP BY 1, 2 ORDER BY 1";
    let mut merged: BTreeMap<(i64, String), i64> = BTreeMap::new();
    for c in cells {
        for r in rows_v(&c.pool, sql, &[tenant], &[bucket, secs]).await? {
            let key = (
                r["ts"].as_i64().unwrap_or(0),
                r["event"].as_str().unwrap_or("").to_string(),
            );
            *merged.entry(key).or_default() += r["n"].as_i64().unwrap_or(0);
        }
    }
    let list: Vec<Value> = merged
        .into_iter()
        .map(|((ts, event), n)| json!({"ts": ts, "event": event, "n": n}))
        .collect();
    Ok(Json(json!({"now": now_s(), "bucket": bucket, "secs": secs, "rows": list})).into_response())
}

fn sum_into(total: &mut Value, part: &Value) {
    if let (Some(t), Some(p)) = (total.as_object_mut(), part.as_object()) {
        for (k, v) in p {
            let add = v.as_i64().unwrap_or(0);
            let cur = t.get(k).and_then(Value::as_i64).unwrap_or(0);
            t.insert(k.clone(), json!(cur + add));
        }
    }
}

fn merge_labels(parts: Vec<Vec<Value>>, key: &str) -> Vec<Value> {
    let mut m: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for r in parts.into_iter().flatten() {
        let label = match &r[key] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let e = m
            .entry(label)
            .or_insert((r["ord"].as_i64().unwrap_or(0), 0));
        e.1 += r["n"].as_i64().unwrap_or(0);
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by_key(|(l, (o, _))| (*o, l.clone()));
    v.into_iter()
        .map(|(l, (o, n))| json!({key: l, "ord": o, "n": n}))
        .collect()
}

const SEEN_SQL: &str = "SELECT label, ord, count(*)::bigint AS n FROM (SELECT CASE WHEN last_seen IS NULL THEN 'never' WHEN last_seen > now() - interval '1 minute' THEN 'under 1 min' WHEN last_seen > now() - interval '5 minutes' THEN '1 to 5 min' WHEN last_seen > now() - interval '15 minutes' THEN '5 to 15 min' WHEN last_seen > now() - interval '1 hour' THEN '15 to 60 min' ELSE 'over 1 hour' END AS label, CASE WHEN last_seen IS NULL THEN 6 WHEN last_seen > now() - interval '1 minute' THEN 1 WHEN last_seen > now() - interval '5 minutes' THEN 2 WHEN last_seen > now() - interval '15 minutes' THEN 3 WHEN last_seen > now() - interval '1 hour' THEN 4 ELSE 5 END AS ord FROM endpoints WHERE ($1 = '' OR tenant = $1)) s GROUP BY label, ord ORDER BY ord";
const VERS_SQL: &str = "SELECT policy_ver_acked AS ver, policy_ver_acked AS ord, count(*)::bigint AS n FROM endpoints WHERE ($1 = '' OR tenant = $1) GROUP BY 1 ORDER BY 1";

async fn dist(cells: &[&Cell], tenant: &str) -> Result<(Vec<Value>, Vec<Value>), StatusCode> {
    let (mut seen, mut vers) = (Vec::new(), Vec::new());
    for c in cells {
        seen.push(rows_v(&c.pool, SEEN_SQL, &[tenant], &[]).await?);
        vers.push(rows_v(&c.pool, VERS_SQL, &[tenant], &[]).await?);
    }
    Ok((merge_labels(seen, "label"), merge_labels(vers, "ver")))
}

const TENANT_ROWS: &str = concat!("SELECT t.tenant, count(e.ep_id)::bigint AS endpoints, (count(*) FILTER (WHERE e.status='active'))::bigint AS active, (count(*) FILTER (WHERE e.status='suspended'))::bigint AS suspended, coalesce(p.ver,0)::bigint AS policy_ver, (count(*) FILTER (WHERE e.policy_ver_acked >= coalesce(p.ver,0)))::bigint AS on_latest, max(e.last_seen) AS last_seen, t.created_at FROM (SELECT tenant, min(stored_at) AS created_at FROM policy_bundles GROUP BY tenant HAVING bool_or(", made!(), ") UNION SELECT tenant, min(last_seen) FROM endpoints WHERE tenant NOT IN (SELECT tenant FROM policy_bundles WHERE ", made!(), ") GROUP BY tenant) t LEFT JOIN endpoints e ON e.tenant = t.tenant LEFT JOIN (SELECT tenant, max(ver) ver FROM policy_bundles GROUP BY tenant) p ON p.tenant = t.tenant GROUP BY t.tenant, t.created_at, p.ver ORDER BY t.tenant");

const COUNTS_SQL: &str = "SELECT count(*)::bigint AS total, (count(*) FILTER (WHERE status='active'))::bigint AS active, (count(*) FILTER (WHERE status='suspended'))::bigint AS suspended, (count(*) FILTER (WHERE last_seen > now() - make_interval(secs => ($1::bigint)::int)))::bigint AS seen_recently, count(DISTINCT tenant)::bigint AS tenants FROM endpoints";
const KEYS_SQL: &str = "SELECT (SELECT count(*) FROM key_sets WHERE state='active')::bigint AS sets_active, (SELECT count(*) FROM key_sets)::bigint AS sets_total, (SELECT count(*) FROM key_sets WHERE state='revoked')::bigint AS sets_revoked, (SELECT count(*) FROM kauth WHERE used_at IS NOT NULL)::bigint AS keys_used, (SELECT count(*) FROM kauth WHERE used_at IS NULL)::bigint AS keys_unused";

async fn counts(a: &App, cells: &[&Cell]) -> Result<(Value, Value), StatusCode> {
    let (mut e, mut k) = (json!({}), json!({}));
    for c in cells {
        sum_into(
            &mut e,
            &one_v(&c.pool, COUNTS_SQL, &[], &[a.cfg.recent_window_s]).await?,
        );
        sum_into(&mut k, &one_v(&c.pool, KEYS_SQL, &[], &[]).await?);
    }
    Ok((e, k))
}

async fn cell_cards(a: &App) -> Result<Vec<Value>, StatusCode> {
    let mut out = Vec::new();
    for c in &a.cells {
        let (e, k) = counts(a, &[c]).await.unwrap_or((json!({}), json!({})));
        let parts = health(a, c).await;
        let tenants = rows_v(
            &c.pool,
            concat!(
                "SELECT tenant FROM policy_bundles WHERE ",
                made!(),
                " UNION SELECT tenant FROM endpoints ORDER BY 1"
            ),
            &[],
            &[],
        )
        .await
        .unwrap_or_default();
        let names: Vec<Value> = tenants.iter().map(|t| t["tenant"].clone()).collect();
        let free = (c.capacity() - a.committed(c).await).max(0);
        out.push(json!({"name": c.name, "region": c.region, "size": c.size(), "capacity": c.capacity(), "free": free, "instances": c.instances(), "mode": c.sim.session.mode, "addr": format!("{}:{}", c.sim.run.epm_host, c.sim.ports.epm_https),
            "endpoints": e, "keys": k, "parts": parts, "up": parts.iter().all(|p| p.up), "tenants": names}));
    }
    Ok(out)
}

async fn admin_overview(State(a): State<Shared>) -> Reply {
    let cards = cell_cards(&a).await?;
    let all: Vec<&Cell> = a.cells.iter().collect();
    let (e, k) = counts(&a, &all).await?;
    let (seen, vers) = dist(&all, "").await?;
    Ok(
        Json(json!({"endpoints": e, "keys": k, "seen": seen, "versions": vers, "cells": cards}))
            .into_response(),
    )
}

async fn admin_cells(State(a): State<Shared>) -> Reply {
    Ok(Json(json!({"cells": cell_cards(&a).await?})).into_response())
}

async fn admin_regions(State(a): State<Shared>) -> Reply {
    let wait = Duration::from_millis(a.cfg.probe_timeout_ms);
    let (mut listed, mut placed, mut error) = (Vec::new(), Vec::new(), None);
    if let Some(g) = &a.global {
        match (g.regions().await, g.tenants().await) {
            (Ok(r), Ok(t)) => (listed, placed) = (r, t),
            (Err(e), _) | (_, Err(e)) => error = Some(e.msg),
        }
    }
    let mut out = Vec::new();
    for r in &listed {
        let id = r["id"].as_str().unwrap_or_default();
        let ports = a
            .cells
            .iter()
            .find(|c| c.region.as_deref() == Some(id))
            .and_then(|c| c.sim.home.as_deref())
            .map(|h| (h.ports.metrics_rcp, h.ports.metrics_eki));
        let (rcp_up, eki_up) = match ports {
            Some((rp, ep)) => (
                probe::part("rcp", LOCAL, rp, wait).await.up,
                probe::part("eki", LOCAL, ep, wait).await.up,
            ),
            None => (false, false),
        };
        let cells: Vec<Value> = a
            .cells
            .iter()
            .filter(|c| c.region.as_deref() == Some(id))
            .map(|c| json!(c.name))
            .collect();
        let tenants: Vec<Value> = placed
            .iter()
            .filter(|t| t["region"].as_str() == Some(id))
            .map(|t| t["name"].clone())
            .collect();
        out.push(json!({"id": id, "rcp": r["rcp"], "eki": r["eki"], "rcp_up": rcp_up, "eki_up": eki_up, "cells": cells, "tenants": tenants}));
    }
    Ok(Json(json!({"regions": out, "global": a.global.is_some(), "error": error})).into_response())
}

const TRACE_SQL: &str = "SELECT (SELECT count(*) FROM endpoints WHERE ep_id = $1)::bigint AS rows, (SELECT count(*) FROM key_sets WHERE ep_id = $1)::bigint AS sets, (SELECT count(*) FROM kauth k JOIN key_sets s USING (set_id) WHERE s.ep_id = $1 AND k.used_at IS NOT NULL)::bigint AS used, (SELECT count(*) FROM audit WHERE ep_id = $1 AND event = 'auth.ok')::bigint AS auths";
const LABEL_MAX: usize = 64;

fn cell_by_id<'a>(a: &'a App, cell_id: &str) -> Option<&'a Cell> {
    a.cells.iter().find(|c| c.sim.run.cell_id == cell_id)
}

async fn traced(a: &App, mut v: Value) -> Value {
    let cell = v["cell"].as_str().and_then(|id| cell_by_id(a, id));
    let mut seen = trace::Seen {
        registered: true,
        enrolled: v["state"] == "enrolled",
        certified: v["serial"].is_string(),
        ..trace::Seen::default()
    };
    if let (Some(c), Some(ep)) = (cell, v["ep_id"].as_str()) {
        if let Ok(row) = one_v(&c.pool, TRACE_SQL, &[ep], &[]).await {
            let at = |k: &str| row[k].as_i64().unwrap_or(0) > 0;
            seen.present = at("rows");
            seen.key_set = at("sets");
            seen.challenged = at("used");
            seen.reported = at("auths");
        }
    }
    v["cell_name"] = json!(cell.map(|c| c.name.clone()));
    v["steps"] = json!(trace::steps(&seen));
    v
}

async fn admin_enrolments(State(a): State<Shared>) -> Reply {
    let g = a.global.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let list = g.pre_list().await.map_err(|e| {
        eprintln!("enrolments: {}", e.msg);
        StatusCode::BAD_GATEWAY
    })?;
    let mut out = Vec::new();
    for v in list.into_iter().rev() {
        out.push(traced(&a, v).await);
    }
    Ok(Json(json!({"enrolments": out})).into_response())
}

#[derive(Deserialize)]
struct PreRegister {
    #[serde(default)]
    tenant: String,
    group: Option<String>,
    label: Option<String>,
}

async fn groups_of(a: &App, tenant: &str) -> Vec<String> {
    let mut out = vec![DEFAULT_GROUP.to_string()];
    let Some(c) = a.cell_of(tenant).await else {
        return out;
    };
    let body = run_sql(
        &c.pool,
        "SELECT body FROM policy_bundles WHERE tenant = $1 ORDER BY ver DESC LIMIT 1",
        &[tenant],
        &[],
    )
    .await
    .ok()
    .and_then(|b| serde_json::from_str::<PolicyBundle>(&b).ok());
    if let Some(b) = body {
        out.extend(b.groups.keys().cloned());
        for p in &b.peers {
            out.push(p.from.clone());
            out.push(p.to.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

async fn known_group(a: &App, tenant: &str, group: Option<String>) -> Result<String, Fail> {
    let group = group
        .filter(|g| !g.is_empty())
        .unwrap_or_else(|| DEFAULT_GROUP.into());
    if groups_of(a, tenant).await.contains(&group) {
        Ok(group)
    } else {
        Err(refuse(
            StatusCode::BAD_REQUEST,
            format!("{tenant} has no group called {group}"),
        ))
    }
}

async fn register_for(
    a: &App,
    w: &Who,
    tenant: &str,
    group: Option<String>,
    label: Option<String>,
) -> Result<Json<Value>, Fail> {
    let g = a
        .global
        .as_ref()
        .ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "no global control plane"))?;
    let label = label.unwrap_or_default().trim().to_string();
    if label.len() > LABEL_MAX || label.chars().any(char::is_control) {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "label is too long or has odd characters",
        ));
    }
    let group = known_group(a, tenant, group).await?;
    let v = g
        .pre_register(tenant, &group, &label)
        .await
        .map_err(gcp_fail)?;
    if let Some(c) = v["cell"].as_str().and_then(|id| cell_by_id(a, id)) {
        note(
            c,
            w,
            "endpoint.preregister",
            &format!(
                "{} for {tenant} ({label})",
                v["pre_id"].as_str().unwrap_or("")
            ),
        )
        .await;
    }
    Ok(Json(traced(a, v).await))
}

async fn preregister(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<PreRegister>,
) -> Result<Json<Value>, Fail> {
    register_for(&a, &w, &b.tenant, b.group, b.label).await
}

async fn tenant_preregister(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<PreRegister>,
) -> Result<Json<Value>, Fail> {
    register_for(&a, &w, &w.tenant, b.group, b.label).await
}

async fn tenant_enrolments(State(a): State<Shared>, Extension(w): Extension<Who>) -> Reply {
    let g = a.global.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let list = g.pre_list().await.map_err(|e| {
        eprintln!("enrolments: {}", e.msg);
        StatusCode::BAD_GATEWAY
    })?;
    let mut out = Vec::new();
    for v in list.into_iter().rev() {
        if v["tenant"].as_str() == Some(w.tenant.as_str()) {
            out.push(traced(&a, v).await);
        }
    }
    Ok(Json(json!({"enrolments": out})).into_response())
}

async fn credential_of(a: &App, tenant: Option<&str>, pre: &str) -> Result<Json<Value>, Fail> {
    let g = a
        .global
        .as_ref()
        .ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "no global control plane"))?;
    let list = g.pre_list().await.map_err(gcp_fail)?;
    let mine = list.iter().any(|v| {
        v["pre_id"].as_str() == Some(pre) && tenant.is_none_or(|t| v["tenant"].as_str() == Some(t))
    });
    if !mine {
        return Err(refuse(
            StatusCode::NOT_FOUND,
            "unknown pre-registered endpoint",
        ));
    }
    let token = g.collect(pre).await.map_err(gcp_fail)?;
    done(json!({"pre_id": pre, "token": token}))
}

async fn tenant_credential(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(pre): Path<String>,
) -> Result<Json<Value>, Fail> {
    credential_of(&a, Some(&w.tenant), &pre).await
}

async fn admin_credential(
    State(a): State<Shared>,
    Path(pre): Path<String>,
) -> Result<Json<Value>, Fail> {
    credential_of(&a, None, &pre).await
}

async fn tenant_groups(State(a): State<Shared>, Extension(w): Extension<Who>) -> Reply {
    Ok(Json(json!({"groups": groups_of(&a, &w.tenant).await})).into_response())
}

#[derive(Deserialize)]
struct StartPre {
    token: Option<String>,
}

async fn preregister_start(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(pre): Path<String>,
    Json(b): Json<StartPre>,
) -> Result<Json<Value>, Fail> {
    start_pre(&a, &w, None, &pre, b.token).await
}

async fn tenant_start(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(pre): Path<String>,
) -> Result<Json<Value>, Fail> {
    start_pre(&a, &w, Some(&w.tenant), &pre, None).await
}

async fn start_pre(
    a: &App,
    w: &Who,
    only: Option<&str>,
    pre: &str,
    given: Option<String>,
) -> Result<Json<Value>, Fail> {
    let g = a
        .global
        .as_ref()
        .ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "no global control plane"))?;
    let list = g.pre_list().await.map_err(gcp_fail)?;
    let v = list
        .iter()
        .find(|v| {
            v["pre_id"].as_str() == Some(pre)
                && only.is_none_or(|t| v["tenant"].as_str() == Some(t))
        })
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "unknown pre-registered endpoint"))?;
    if v["state"] != "pending" {
        return Err(refuse(
            StatusCode::CONFLICT,
            "this endpoint has no waiting credential yet: its region has not issued it, or it is already enrolled",
        ));
    }
    let c = v["cell"]
        .as_str()
        .and_then(|id| cell_by_id(a, id))
        .ok_or_else(|| {
            refuse(
                StatusCode::NOT_FOUND,
                "its cell is not known to this dashboard",
            )
        })?;
    let token = match given.filter(|t| !t.is_empty()) {
        Some(t) => t,
        None => g.collect(pre).await.map_err(gcp_fail)?,
    };
    let tenant = v["tenant"].as_str().unwrap_or_default();
    let epm = format!("{}:{}", c.sim.run.epm_host, c.sim.ports.epm_https);
    let body = json!({"id": pre, "cell": c.id, "tenant": tenant, "epm": epm, "tokens": [token]})
        .to_string();
    let (code, text) = http::call(
        &a.cfg.fleetd,
        "POST",
        "/fleets",
        &a.cfg.fleetd_token,
        Some(&body),
    )
    .await
    .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if code != 200 {
        return Err(refuse(
            StatusCode::BAD_GATEWAY,
            format!("fleet agent said {code}: {text}"),
        ));
    }
    note(c, w, "endpoint.start", &format!("{pre} for {tenant}")).await;
    done(json!({"fleet": pre}))
}

async fn admin_tenants(State(a): State<Shared>) -> Reply {
    let mut out = Vec::new();
    for c in &a.cells {
        for mut r in rows_v(&c.pool, TENANT_ROWS, &[], &[]).await? {
            r["cell"] = json!(c.name);
            r["region"] = json!(c.region);
            out.push(r);
        }
    }
    Ok(Json(out).into_response())
}

async fn admin_series(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    series(&a, &q).await
}

async fn admin_events(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    events(
        &a,
        &a.pick(q.cell.as_deref()),
        q.tenant.as_deref().unwrap_or(""),
        secs_of(&a, &q),
    )
    .await
}

async fn admin_audit(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let c = a.first(q.cell.as_deref())?;
    let off = q.offset.unwrap_or(0);
    let cols = "id, ts, ep_id, event, detail";
    match q.event.as_deref().filter(|e| !e.is_empty()) {
        Some(e) => {
            paged(
                &c.pool,
                cols,
                "FROM audit WHERE event = $1",
                "id DESC",
                &[e],
                off,
                a.cfg.page_size,
            )
            .await
        }
        None => {
            paged(
                &c.pool,
                cols,
                "FROM audit",
                "id DESC",
                &[],
                off,
                a.cfg.page_size,
            )
            .await
        }
    }
}

fn scoped(a: &App, w: &Who, q: &Win) -> Result<String, StatusCode> {
    let t = if w.admin {
        q.tenant.clone().unwrap_or_default()
    } else {
        w.tenant.clone()
    };
    if t.is_empty() {
        Err(StatusCode::BAD_REQUEST)
    } else {
        let _ = a;
        Ok(t)
    }
}

async fn t_cell<'a>(a: &'a App, t: &str) -> Result<&'a Cell, StatusCode> {
    a.cell_of(t).await.ok_or(StatusCode::NOT_FOUND)
}

async fn t_summary(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Query(q): Query<Win>,
) -> Reply {
    let t = scoped(&a, &w, &q)?;
    let c = t_cell(&a, &t).await?;
    let counts = one(&c.pool, "SELECT count(*)::bigint AS total, (count(*) FILTER (WHERE status='active'))::bigint AS active, (count(*) FILTER (WHERE status='suspended'))::bigint AS suspended, (count(*) FILTER (WHERE last_seen > now() - interval '15 minutes'))::bigint AS online, (count(*) FILTER (WHERE policy_ver_acked < (SELECT coalesce(max(ver),0) FROM policy_bundles WHERE tenant = $1)))::bigint AS behind FROM endpoints WHERE tenant = $1", &[&t], &[]).await?;
    let policy = rows(
        &c.pool,
        "SELECT ver, stored_at FROM policy_bundles WHERE tenant = $1 ORDER BY ver DESC LIMIT 5",
        &[&t],
        &[],
    )
    .await?;
    let ev = rows(&c.pool, "SELECT a.event, count(*)::bigint AS n FROM audit a JOIN endpoints e USING (ep_id) WHERE e.tenant = $1 AND a.ts > now() - interval '24 hours' GROUP BY a.event ORDER BY n DESC", &[&t], &[]).await?;
    let keys = one(&c.pool, "SELECT (count(*) FILTER (WHERE s.state='active'))::bigint AS active_sets, (count(*) FILTER (WHERE s.state='revoked'))::bigint AS revoked_sets FROM key_sets s JOIN endpoints e USING (ep_id) WHERE e.tenant = $1", &[&t], &[]).await?;
    let (seen, vers) = dist(&[c], &t).await?;
    Ok(raw(format!(
        r#"{{"tenant":"{t}","cell":"{}","size":"{}","counts":{counts},"policy":{policy},"events":{ev},"keys":{keys},"seen":{},"versions":{}}}"#,
        c.name,
        c.size(),
        json!(seen),
        json!(vers)
    )))
}

async fn t_endpoints(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Query(q): Query<Win>,
) -> Reply {
    let t = scoped(&a, &w, &q)?;
    let c = t_cell(&a, &t).await?;
    let filter = match q.status.as_deref() {
        Some("active") => "AND e.status='active'",
        Some("suspended") => "AND e.status='suspended'",
        _ => "",
    };
    let from = format!("FROM endpoints e WHERE e.tenant = $1 {filter}");
    paged(&c.pool, "e.ep_id, e.status, e.cert_serial, e.policy_ver_acked, e.last_seen, (SELECT count(*) FROM key_sets s WHERE s.ep_id = e.ep_id AND s.state='active')::bigint AS active_sets, (SELECT count(*) FROM key_sets s WHERE s.ep_id = e.ep_id AND s.state='revoked')::bigint AS revoked_sets", &from, "e.ep_id", &[&t], q.offset.unwrap_or(0), a.cfg.page_size).await
}

async fn t_audit(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Query(q): Query<Win>,
) -> Reply {
    let t = scoped(&a, &w, &q)?;
    let c = t_cell(&a, &t).await?;
    let off = q.offset.unwrap_or(0);
    let cols = "a.id, a.ts, a.ep_id, a.event, a.detail";
    match q.event.as_deref().filter(|e| !e.is_empty()) {
        Some(e) => {
            paged(
                &c.pool,
                cols,
                "FROM audit a JOIN endpoints e USING (ep_id) WHERE e.tenant = $1 AND a.event = $2",
                "a.id DESC",
                &[&t, e],
                off,
                a.cfg.page_size,
            )
            .await
        }
        None => {
            paged(
                &c.pool,
                cols,
                "FROM audit a JOIN endpoints e USING (ep_id) WHERE e.tenant = $1",
                "a.id DESC",
                &[&t],
                off,
                a.cfg.page_size,
            )
            .await
        }
    }
}

async fn t_events(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Query(q): Query<Win>,
) -> Reply {
    let t = scoped(&a, &w, &q)?;
    let c = t_cell(&a, &t).await?;
    events(&a, &[c], &t, secs_of(&a, &q)).await
}

fn flat(
    v: &Value,
    path: &str,
    scalars: &mut BTreeMap<String, String>,
    sets: &mut BTreeMap<String, BTreeSet<String>>,
) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if path.is_empty() && SKIP_FIELDS.contains(&k.as_str()) {
                    continue;
                }
                let key = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                flat(x, &key, scalars, sets);
            }
        }
        Value::Array(a) => {
            sets.insert(path.to_string(), a.iter().map(describe).collect());
        }
        other => {
            scalars.insert(
                path.to_string(),
                other.to_string().trim_matches('"').to_string(),
            );
        }
    }
}

fn describe(v: &Value) -> String {
    match (v["from"].as_str(), v["to"].as_str(), v["allow"].as_bool()) {
        (Some(f), Some(t), Some(a)) => {
            format!("{f} to {t}, {}", if a { "allowed" } else { "denied" })
        }
        _ => v.to_string().trim_matches('"').to_string(),
    }
}

fn diff(before: &Value, after: &Value) -> Vec<Value> {
    let (mut s0, mut a0, mut s1, mut a1) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    flat(before, "", &mut s0, &mut a0);
    flat(after, "", &mut s1, &mut a1);
    let mut out = Vec::new();
    for (k, v) in &s1 {
        match s0.get(k) {
            Some(o) if o == v => {}
            Some(o) => out.push(json!({"field": k, "kind": "changed", "before": o, "after": v})),
            None => out.push(json!({"field": k, "kind": "added", "before": "", "after": v})),
        }
    }
    let empty = BTreeSet::new();
    for k in a1.keys().chain(a0.keys()).collect::<BTreeSet<_>>() {
        let (o, n) = (a0.get(k).unwrap_or(&empty), a1.get(k).unwrap_or(&empty));
        for x in n.difference(o) {
            out.push(json!({"field": k, "kind": "added", "before": "", "after": x}));
        }
        for x in o.difference(n) {
            out.push(json!({"field": k, "kind": "removed", "before": x, "after": ""}));
        }
    }
    out
}

async fn t_policy(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Query(q): Query<Win>,
) -> Reply {
    let t = scoped(&a, &w, &q)?;
    let c = t_cell(&a, &t).await?;
    let list = rows_v(
        &c.pool,
        "SELECT ver, body, stored_at FROM policy_bundles WHERE tenant = $1 ORDER BY ver",
        &[&t],
        &[],
    )
    .await?;
    let mut history = Vec::new();
    let mut prev: Option<Value> = None;
    let mut current = json!({});
    for r in &list {
        let body: Value = serde_json::from_str(r["body"].as_str().unwrap_or("{}")).map_err(fail)?;
        let changes = prev.as_ref().map(|p| diff(p, &body)).unwrap_or_default();
        let acked = one_v(&c.pool, "SELECT count(*)::bigint AS n FROM endpoints WHERE tenant = $1 AND policy_ver_acked >= $2::bigint", &[&t], &[r["ver"].as_i64().unwrap_or(0)]).await?;
        history.push(json!({"ver": r["ver"], "stored_at": r["stored_at"], "first": prev.is_none(), "changes": changes, "acked": acked["n"]}));
        prev = Some(body.clone());
        current = body;
    }
    history.reverse();
    history.truncate(HISTORY);
    Ok(Json(
        json!({"tenant": t, "mode": c.sim.session.mode, "current": current, "history": history}),
    )
    .into_response())
}

#[derive(Deserialize, Clone)]
struct PeerIn {
    from: String,
    to: String,
    allow: Option<bool>,
}

#[derive(Deserialize, Default, Clone)]
struct PolicyIn {
    #[serde(default)]
    tenant: String,
    keepalive_s: Option<u64>,
    offline_max_s: Option<u64>,
    max_failures: Option<u32>,
    key_ttl_s: Option<u64>,
    peers: Option<Vec<PeerIn>>,
}

fn within<T: PartialOrd + std::fmt::Display + Copy>(
    r: &RangeInclusive<T>,
    v: T,
    what: &str,
) -> Result<(), Fail> {
    if r.contains(&v) {
        return Ok(());
    }
    Err(refuse(
        StatusCode::BAD_REQUEST,
        format!("{what} must be between {} and {}", r.start(), r.end()),
    ))
}

fn peer_rules(list: &[PeerIn]) -> Result<Vec<PeerRule>, Fail> {
    list.iter()
        .map(|p| {
            Ok(PeerRule {
                from: clean_name(&p.from)?,
                to: clean_name(&p.to)?,
                allow: p.allow.unwrap_or(true),
                idle_s: None,
            })
        })
        .collect()
}

fn make_change(cur: &PolicyBundle, b: &PolicyIn) -> Result<PolicyChange, Fail> {
    let mut change = PolicyChange::default();
    if let Some(v) = b.keepalive_s.filter(|v| *v != cur.keepalive_s) {
        within(&KEEPALIVE_S, v, "keepalive")?;
        change.keepalive_s = Some(v);
    }
    if let Some(v) = b.offline_max_s.filter(|v| *v != cur.offline_max_s) {
        within(&OFFLINE_S, v, "offline limit")?;
        change.offline_max_s = Some(v);
    }
    if let Some(v) = b.max_failures.filter(|v| *v != cur.auth.max_failures) {
        within(&MAX_FAILURES, v, "max failures")?;
        change.auth = Some(AuthRules {
            max_failures: v,
            ..cur.auth.clone()
        });
    }
    if let Some(v) = b.key_ttl_s.filter(|v| *v != cur.keys.ttl_s) {
        within(&KEY_TTL_S, v, "key set lifetime")?;
        change.keys = Some(KeyRules {
            ttl_s: v,
            ..cur.keys.clone()
        });
    }
    if let Some(list) = &b.peers {
        let rules = peer_rules(list)?;
        if rules != cur.peers {
            change.peers = Some(rules);
        }
    }
    Ok(change)
}

fn base_policy(c: &Cell) -> PolicyBundle {
    let mut base = common::policy::from_settings(&c.sim, "", 0);
    base.peers = vec![PeerRule {
        from: DEFAULT_GROUP.into(),
        to: DEFAULT_GROUP.into(),
        allow: true,
        idle_s: None,
    }];
    base
}

async fn base_policy_route(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let c = a.first(q.cell.as_deref())?;
    Ok(Json(base_policy(c)).into_response())
}

async fn apply_policy(a: &App, w: &Who, tenant: &str, b: &PolicyIn) -> Result<Json<Value>, Fail> {
    let c = a
        .cell_of(tenant)
        .await
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "unknown tenant"))?;
    let body = run_sql(
        &c.pool,
        "SELECT body FROM policy_bundles WHERE tenant = $1 ORDER BY ver DESC LIMIT 1",
        &[tenant],
        &[],
    )
    .await
    .map_err(|s| refuse(s, "no current policy"))?;
    let cur: PolicyBundle =
        serde_json::from_str(&body).map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let change = make_change(&cur, b)?;
    if change == PolicyChange::default() {
        return Err(refuse(StatusCode::BAD_REQUEST, "nothing to change"));
    }
    let admin = Admin::connect(&c.sim).map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    let sent = admin
        .publish(tenant, &change)
        .await
        .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    note(c, w, "policy.publish", &format!("{tenant} v{}", sent.ver)).await;
    done(json!({"tenant": tenant, "ver": sent.ver}))
}

async fn publish_policy(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<PolicyIn>,
) -> Result<Json<Value>, Fail> {
    apply_policy(&a, &w, &b.tenant, &b).await
}

async fn publish_own_policy(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<PolicyIn>,
) -> Result<Json<Value>, Fail> {
    apply_policy(&a, &w, &w.tenant, &b).await
}

async fn eki_overview(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let cells = a.pick(q.cell.as_deref());
    let (e, k) = counts(&a, &cells).await?;
    let mut parts = Vec::new();
    for c in &cells {
        for mut p in serde_json::to_value(health(&a, c).await)
            .map_err(fail)?
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            p["name"] = json!(format!("{} / {}", c.name, p["name"].as_str().unwrap_or("")));
            parts.push(p);
        }
    }
    Ok(Json(json!({"endpoints": e, "keys": k, "parts": parts, "cells": cells.iter().map(|c| c.name.clone()).collect::<Vec<_>>()})).into_response())
}

async fn eki_keysets(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let cells = a.pick(q.cell.as_deref());
    let (mut states, mut usage, mut expiry) = (Vec::new(), Vec::new(), Vec::new());
    for c in &cells {
        states.extend(
            rows_v(
                &c.pool,
                "SELECT state, count(*)::bigint AS sets FROM key_sets GROUP BY state",
                &[],
                &[],
            )
            .await?,
        );
        usage.extend(rows_v(&c.pool, "SELECT e.tenant, (count(*) FILTER (WHERE k.used_at IS NOT NULL))::bigint AS used, (count(*) FILTER (WHERE k.used_at IS NULL))::bigint AS unused FROM kauth k JOIN key_sets s USING (set_id) JOIN endpoints e USING (ep_id) GROUP BY e.tenant", &[], &[]).await?);
        expiry.push(rows_v(&c.pool, "SELECT label, count(*)::bigint AS n FROM (SELECT CASE WHEN expires_at < now() THEN 'expired' WHEN expires_at < now() + interval '5 minutes' THEN 'under 5 min' WHEN expires_at < now() + interval '15 minutes' THEN '5 to 15 min' ELSE 'over 15 min' END AS label FROM key_sets WHERE state='active') s GROUP BY label", &[], &[]).await?);
    }
    let mut by: BTreeMap<String, i64> = BTreeMap::new();
    for s in states {
        *by.entry(s["state"].as_str().unwrap_or("").to_string())
            .or_default() += s["sets"].as_i64().unwrap_or(0);
    }
    let states: Vec<Value> = by
        .into_iter()
        .map(|(s, n)| json!({"state": s, "sets": n}))
        .collect();
    Ok(Json(json!({"states": states, "usage": usage, "expiry": merge_labels(expiry, "label"), "low_below": a.cfg.low_keys_below})).into_response())
}

async fn eki_low(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let c = a.first(q.cell.as_deref())?;
    let from = format!("FROM (SELECT e.ep_id, e.tenant, count(s.set_id)::bigint AS active_sets, max(s.expires_at) AS last_expiry FROM endpoints e LEFT JOIN key_sets s ON s.ep_id = e.ep_id AND s.state='active' GROUP BY e.ep_id, e.tenant HAVING count(s.set_id) < {}) l", a.cfg.low_keys_below);
    paged(
        &c.pool,
        "ep_id, tenant, active_sets, last_expiry",
        &from,
        "active_sets, ep_id",
        &[],
        q.offset.unwrap_or(0),
        a.cfg.page_size,
    )
    .await
}

async fn eki_refused(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let c = a.first(q.cell.as_deref())?;
    paged(
        &c.pool,
        "id, ts, ep_id, event, detail",
        "FROM audit WHERE event LIKE 'auth.%' AND event <> 'auth.ok'",
        "id DESC",
        &[],
        q.offset.unwrap_or(0),
        a.cfg.page_size,
    )
    .await
}

async fn eki_event_names(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let c = a.first(q.cell.as_deref())?;
    Ok(raw(rows(
        &c.pool,
        "SELECT event, count(*)::bigint AS n FROM audit GROUP BY event ORDER BY n DESC",
        &[],
        &[],
    )
    .await?))
}

async fn eki_regional(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    let (mut tenants, mut policy, mut parts) = (Vec::new(), Vec::new(), Vec::new());
    for c in a.pick(q.cell.as_deref()) {
        for mut r in rows_v(&c.pool, TENANT_ROWS, &[], &[]).await? {
            r["cell"] = json!(c.name);
            tenants.push(r);
        }
        for mut r in rows_v(&c.pool, "SELECT b.tenant, b.ver, b.stored_at, (SELECT count(*) FROM endpoints e WHERE e.tenant=b.tenant AND e.policy_ver_acked >= b.ver)::bigint AS acked, (SELECT count(*) FROM endpoints e WHERE e.tenant=b.tenant AND e.status='active')::bigint AS active FROM policy_bundles b ORDER BY b.stored_at DESC LIMIT 30", &[], &[]).await? {
            r["cell"] = json!(c.name);
            policy.push(r);
        }
        for p in health(&a, c).await {
            parts.push(json!({"name": format!("{} / {}", c.name, p.name), "up": p.up, "connections": p.connections, "requests": p.requests}));
        }
    }
    Ok(Json(json!({"tenants": tenants, "policy": policy, "parts": parts})).into_response())
}

async fn eki_series(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    series(&a, &q).await
}

async fn eki_events(State(a): State<Shared>, Query(q): Query<Win>) -> Reply {
    events(&a, &a.pick(q.cell.as_deref()), "", secs_of(&a, &q)).await
}

fn clean_name(s: &str) -> Result<String, Fail> {
    let n = s.trim().to_lowercase();
    if n.is_empty()
        || n.len() > NAME_MAX
        || !n
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "use lowercase letters, digits and dashes only",
        ));
    }
    Ok(n)
}

async fn note(c: &Cell, who: &Who, what: &str, detail: &str) {
    let _ = sqlx::query("INSERT INTO audit (ep_id, event, detail) VALUES (NULL, $1, $2)")
        .bind(format!("{ADMIN_EVENT}{what}"))
        .bind(format!("{} : {detail}", who.name))
        .execute(&c.pool)
        .await;
}

fn done(v: Value) -> Result<Json<Value>, Fail> {
    Ok(Json(v))
}

#[derive(Deserialize)]
struct NewTenant {
    name: String,
    cell: Option<String>,
    region: Option<String>,
    endpoints: Option<usize>,
    policy: Option<PolicyIn>,
}

fn gcp_fail(e: global::Refused) -> Fail {
    let status = match e.status {
        400 | 404 => StatusCode::BAD_REQUEST,
        409 => StatusCode::CONFLICT,
        _ => StatusCode::BAD_GATEWAY,
    };
    refuse(status, e.msg)
}

async fn roomiest<'a>(a: &'a App, region: &str, want: usize) -> Option<&'a Cell> {
    let mut best: Option<(&Cell, i64)> = None;
    for c in a
        .cells
        .iter()
        .filter(|c| c.region.as_deref() == Some(region))
    {
        let free = (c.capacity() - a.committed(c).await).max(0);
        if free >= want as i64 && best.is_none_or(|(_, f)| free > f) {
            best = Some((c, free));
        }
    }
    best.map(|(c, _)| c)
}

async fn undo(a: &App, name: &str, assigned: Option<&Cell>) {
    if let Some(c) = assigned {
        if let Ok(admin) = Admin::connect(&c.sim) {
            let _ = admin.unassign(name).await;
        }
    }
    if let Some(g) = &a.global {
        let _ = g.remove(name).await;
    }
}

async fn create_tenant(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<NewTenant>,
) -> Result<Json<Value>, Fail> {
    let name = clean_name(&b.name)?;
    if a.cell_of(&name).await.is_some() {
        return Err(refuse(StatusCode::CONFLICT, "tenant already exists"));
    }
    let want = b.endpoints.unwrap_or(0);
    let named = match b.cell.as_deref().filter(|n| !n.is_empty()) {
        Some(n) => Some(
            a.cell(n)
                .ok_or_else(|| refuse(StatusCode::BAD_REQUEST, "unknown cell"))?,
        ),
        None => None,
    };
    let mut placed = false;
    let c = match &a.global {
        None => named.ok_or_else(|| refuse(StatusCode::BAD_REQUEST, "choose a cell"))?,
        Some(g) => {
            let region = b
                .region
                .clone()
                .filter(|r| !r.is_empty())
                .or_else(|| named.and_then(|c| c.region.clone()));
            let view = g.place(&name, region.as_deref()).await.map_err(gcp_fail)?;
            placed = true;
            let id = view["region"].as_str().unwrap_or_default().to_string();
            let found = match named {
                Some(c) if c.region.as_deref() == Some(id.as_str()) => Some(c),
                Some(_) => None,
                None => roomiest(&a, &id, want).await,
            };
            match found {
                Some(c) => c,
                None => {
                    undo(&a, &name, None).await;
                    return Err(refuse(
                        StatusCode::BAD_REQUEST,
                        format!("no cell in {id} can take this tenant"),
                    ));
                }
            }
        }
    };
    if let Err(e) = room(&a, c, want).await {
        if placed {
            undo(&a, &name, None).await;
        }
        return Err(e);
    }
    let admin = Admin::connect(&c.sim).map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if c.region.is_some() {
        if let Err(e) = admin.assign(&name).await {
            undo(&a, &name, None).await;
            return Err(refuse(StatusCode::BAD_GATEWAY, e));
        }
    }
    let base = base_policy(c);
    let given = b.policy.clone().unwrap_or_default();
    let mut change = make_change(&base, &given)?;
    change.groups = Some(BTreeMap::new());
    change.peers = Some(match &given.peers {
        Some(list) => peer_rules(list)?,
        None => base.peers.clone(),
    });
    let sent = match admin.publish(&name, &change).await {
        Ok(s) => s,
        Err(e) => {
            undo(&a, &name, c.region.as_ref().map(|_| c)).await;
            return Err(refuse(StatusCode::BAD_GATEWAY, e));
        }
    };
    note(
        c,
        &w,
        "tenant.create",
        &format!(
            "{name} in {}{}, policy v{}",
            c.name,
            c.region
                .as_deref()
                .map_or(String::new(), |r| format!(" ({r})")),
            sent.ver
        ),
    )
    .await;
    let fleet = if want > 0 {
        Some(start_fleet(&a, c, &w, &name, DEFAULT_GROUP, want).await?)
    } else {
        None
    };
    done(
        json!({"tenant": name, "cell": c.name, "region": c.region, "policy": sent.ver, "fleet": fleet, "endpoints": want}),
    )
}

#[derive(Deserialize)]
struct Provision {
    tenant: String,
    count: usize,
    group: Option<String>,
}

async fn provision(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<Provision>,
) -> Result<Json<Value>, Fail> {
    if b.count == 0 || b.count as i64 > MAX_ACTION {
        return Err(refuse(StatusCode::BAD_REQUEST, "count out of range"));
    }
    let c = a
        .cell_of(&b.tenant)
        .await
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "unknown tenant"))?;
    let group = known_group(&a, &b.tenant, b.group).await?;
    room(&a, c, b.count).await?;
    let id = start_fleet(&a, c, &w, &b.tenant, &group, b.count).await?;
    done(json!({"fleet": id, "tokens": b.count}))
}

async fn room(a: &App, c: &Cell, want: usize) -> Result<(), Fail> {
    let free = (c.capacity() - a.committed(c).await).max(0);
    if want as i64 > free {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            format!("{} has room for {free} more endpoints", c.name),
        ));
    }
    Ok(())
}

async fn start_fleet(
    a: &App,
    c: &Cell,
    w: &Who,
    tenant: &str,
    group: &str,
    count: usize,
) -> Result<String, Fail> {
    let admin = Admin::connect(&c.sim).map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    let tokens = admin
        .tokens(tenant, group, count, a.cfg.token_ttl_s)
        .await
        .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    let id = format!("{tenant}-{}", now_s());
    let epm = format!("{}:{}", c.sim.run.epm_host, c.sim.ports.epm_https);
    let body =
        json!({"id": id, "cell": c.id, "tenant": tenant, "epm": epm, "tokens": tokens}).to_string();
    let (code, text) = http::call(
        &a.cfg.fleetd,
        "POST",
        "/fleets",
        &a.cfg.fleetd_token,
        Some(&body),
    )
    .await
    .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if code != 200 {
        return Err(refuse(
            StatusCode::BAD_GATEWAY,
            format!("fleet agent said {code}: {text}"),
        ));
    }
    note(
        c,
        w,
        "endpoints.provision",
        &format!("{count} endpoints for {tenant} (fleet {id})"),
    )
    .await;
    Ok(id)
}

async fn delete_tenant(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(tenant): Path<String>,
) -> Result<Json<Value>, Fail> {
    let c = a
        .cell_of(&tenant)
        .await
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "unknown tenant"))?;
    let mut stopped = 0;
    for f in a
        .fleet_list()
        .await
        .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?
    {
        if f["info"]["tenant"].as_str() == Some(tenant.as_str()) {
            let id = f["info"]["id"].as_str().unwrap_or_default();
            let _ = http::call(
                &a.cfg.fleetd,
                "DELETE",
                &format!("/fleets/{id}"),
                &a.cfg.fleetd_token,
                None,
            )
            .await;
            stopped += 1;
        }
    }
    tokio::time::sleep(Duration::from_secs(DRAIN_S)).await;
    let mut tx = c
        .pool
        .begin()
        .await
        .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    for sql in DELETE_TENANT {
        sqlx::query(sql)
            .bind(&tenant)
            .execute(&mut *tx)
            .await
            .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    tx.commit()
        .await
        .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if c.region.is_some() {
        if let Ok(admin) = Admin::connect(&c.sim) {
            let _ = admin.unassign(&tenant).await;
        }
    }
    if let Some(g) = &a.global {
        let _ = g.remove(&tenant).await;
    }
    note(
        c,
        &w,
        "tenant.delete",
        &format!("{tenant} from {} ({stopped} fleets stopped)", c.name),
    )
    .await;
    done(json!({"deleted": tenant, "fleets": stopped}))
}

async fn fleets(State(a): State<Shared>) -> Result<Json<Value>, Fail> {
    let (code, text) = http::call(&a.cfg.fleetd, "GET", "/fleets", &a.cfg.fleetd_token, None)
        .await
        .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if code != 200 {
        return Err(refuse(
            StatusCode::BAD_GATEWAY,
            format!("fleet agent said {code}"),
        ));
    }
    let mut v: Value =
        serde_json::from_str(&text).map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if let Some(list) = v["fleets"].as_array_mut() {
        for f in list {
            let name = a
                .cells
                .iter()
                .find(|c| f["info"]["cell"].as_str() == Some(c.id.as_str()))
                .map(|c| c.name.clone());
            if let Some(n) = name {
                f["info"]["cell"] = json!(n);
            }
        }
    }
    Ok(Json(v))
}

async fn stop_fleet(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Fail> {
    let (code, _) = http::call(
        &a.cfg.fleetd,
        "DELETE",
        &format!("/fleets/{id}"),
        &a.cfg.fleetd_token,
        None,
    )
    .await
    .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if code != 204 {
        return Err(refuse(
            StatusCode::BAD_GATEWAY,
            format!("fleet agent said {code}"),
        ));
    }
    if let Some(c) = a.cells.first() {
        note(c, &w, "fleet.stop", &id).await;
    }
    done(json!({"stopped": id}))
}

#[derive(Deserialize)]
struct Act {
    tenant: String,
    action: String,
    ep_ids: Option<Vec<String>>,
    count: Option<i64>,
    all: Option<bool>,
}

async fn act(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<Act>,
) -> Result<Json<Value>, Fail> {
    let (path, needs) = match b.action.as_str() {
        "suspend" => ("suspend", Some("active")),
        "resume" => ("resume", Some("suspended")),
        "revoke_keys" => ("keys/revoke", None),
        "issue_keys" => ("keys/issue", None),
        "rotate_keys" => ("keys/revoke", None),
        _ => return Err(refuse(StatusCode::BAD_REQUEST, "unknown action")),
    };
    let c = a
        .cell_of(&b.tenant)
        .await
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "unknown tenant"))?;
    let eps: Vec<String> = match b.ep_ids.filter(|v| !v.is_empty()) {
        Some(v) => {
            let all = rows_v(
                &c.pool,
                "SELECT ep_id FROM endpoints WHERE tenant = $1",
                &[&b.tenant],
                &[],
            )
            .await
            .map_err(|s| refuse(s, "database"))?;
            let known: Vec<&str> = all.iter().filter_map(|r| r["ep_id"].as_str()).collect();
            v.into_iter()
                .filter(|e| known.contains(&e.as_str()))
                .collect()
        }
        None => {
            let n = if b.all == Some(true) {
                MAX_ACTION
            } else {
                b.count.unwrap_or(1).clamp(1, MAX_ACTION)
            };
            let filter = needs.map_or(String::new(), |s| format!("AND status = '{s}'"));
            let sql = format!(
                "SELECT ep_id FROM endpoints WHERE tenant = $1 {filter} ORDER BY ep_id LIMIT {n}"
            );
            rows_v(&c.pool, &sql, &[&b.tenant], &[])
                .await
                .map_err(|s| refuse(s, "database"))?
                .iter()
                .filter_map(|r| r["ep_id"].as_str().map(String::from))
                .collect()
        }
    };
    if eps.is_empty() {
        return Err(refuse(StatusCode::BAD_REQUEST, "no matching endpoints"));
    }
    let admin = Admin::connect(&c.sim).map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    admin
        .act(path, &eps)
        .await
        .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    if b.action == "rotate_keys" {
        admin
            .act("keys/issue", &eps)
            .await
            .map_err(|e| refuse(StatusCode::BAD_GATEWAY, e))?;
    }
    note(
        c,
        &w,
        &b.action,
        &format!(
            "{} endpoints of {} ({})",
            eps.len(),
            b.tenant,
            eps.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        ),
    )
    .await;
    done(json!({"action": b.action, "endpoints": eps.len()}))
}

async fn pool(s: &Settings) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(DB_HOST)
        .port(s.db.pg_port)
        .username(&s.db.pg_user)
        .database(&s.db.cell_db);
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(MAX_POOL)
        .acquire_timeout(Duration::from_secs(3))
        .connect_lazy_with(opts)
}

#[derive(Deserialize)]
struct ResizeIn {
    size: String,
}

fn unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn job_json(a: &App, id: &str) -> Value {
    let jobs = a.jobs.lock().unwrap_or_else(|e| e.into_inner());
    jobs.get(id).map_or(Value::Null, |j| json!(j))
}

async fn begin_resize(a: &Shared, c: &Cell, w: &Who, to: &str) -> Result<Json<Value>, Fail> {
    let cfg = a
        .cfg
        .resize
        .clone()
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "resize is not set up"))?;
    let from = c.size();
    let committed = a.committed(c).await;
    let last = a
        .saved
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last
        .get(&c.id)
        .copied();
    let target = {
        let mut jobs = a.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let busy = jobs.get(&c.id).is_some_and(|j| j.state == resize::RUNNING);
        let target = resize::plan(&resize::Ask {
            sizes: &a.sizes,
            from: &from,
            to,
            committed,
            busy,
            last,
            now: unix_s(),
            cooldown_s: cfg.cooldown_s,
        })
        .map_err(|e| refuse(StatusCode::BAD_REQUEST, e))?;
        jobs.insert(
            c.id.clone(),
            resize::Job {
                cell: c.name.clone(),
                from: from.clone(),
                to: target.name.clone(),
                state: resize::RUNNING,
                note: "stopping the cell".into(),
                started: unix_s(),
                ended: None,
            },
        );
        target
    };
    note(c, w, "cell.resize", &format!("{from} to {}", target.name)).await;
    let (app, id) = (a.clone(), c.id.clone());
    tokio::spawn(async move { carry_out(app, id, target, cfg).await });
    done(json!({"job": job_json(a, &c.id)}))
}

fn progress(a: &App, id: &str, state: &'static str, text: &str) {
    let mut jobs = a.jobs.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(j) = jobs.get_mut(id) {
        j.state = state;
        j.note = text.to_string();
        if state != resize::RUNNING {
            j.ended = Some(unix_s());
        }
    }
}

async fn carry_out(a: Shared, id: String, target: resize::SizeCfg, cfg: resize::ResizeCfg) {
    let Some(c) = a.cells.iter().find(|c| c.id == id) else {
        return;
    };
    let before = resize::SizeCfg {
        name: c.size(),
        capacity: c.capacity(),
        instances: c.instances(),
    };
    let spec = resize::Spec {
        ctl: cfg.ctl.clone(),
        workdir: cfg.workdir.clone(),
        config: c.config.clone(),
        data_dir: c.sim.run.data_dir.clone(),
        log: std::path::PathBuf::from(&cfg.state_dir).join(format!("resize-{id}.log")),
    };
    let path = std::path::PathBuf::from(&cfg.workdir).join(&c.config);
    let result = switch(&a, c, &spec, &path, &target, &cfg).await;
    match result {
        Ok(()) => {
            {
                let mut s = a.saved.lock().unwrap_or_else(|e| e.into_inner());
                s.sizes.insert(id.clone(), target.name.clone());
                s.last.insert(id.clone(), unix_s());
                resize::save(&cfg, &s);
            }
            progress(&a, &id, resize::DONE, "the cell is back with its new size");
        }
        Err(e) => {
            progress(
                &a,
                &id,
                resize::RUNNING,
                "failed, putting the old size back",
            );
            let back = switch(&a, c, &spec, &path, &before, &cfg).await;
            let tail = back
                .err()
                .map_or(String::new(), |b| format!(" ; old size not back: {b}"));
            progress(&a, &id, resize::FAILED, &format!("{e}{tail}"));
        }
    }
}

async fn switch(
    a: &Shared,
    c: &Cell,
    spec: &resize::Spec,
    path: &std::path::Path,
    to: &resize::SizeCfg,
    cfg: &resize::ResizeCfg,
) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cell config: {e}"))?;
    let edited = resize::set_instances(&text, to.instances)
        .ok_or_else(|| format!("{} has no {} line", spec.config, resize::INSTANCES_KEY))?;
    resize::down(spec).await?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, edited).map_err(|e| format!("cell config: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cell config: {e}"))?;
    progress(a, &c.id, resize::RUNNING, "starting the cell");
    c.set_live(to);
    resize::resume(spec).await?;
    let up = resize::wait_up(
        Duration::from_secs(cfg.ready_timeout_s),
        Duration::from_millis(cfg.poll_ms),
        || async { health(a, c).await.iter().all(|p| p.up) },
    )
    .await;
    if up {
        Ok(())
    } else {
        Err(format!(
            "the cell was not up after {} s",
            cfg.ready_timeout_s
        ))
    }
}

async fn tenant_resize(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Json(b): Json<ResizeIn>,
) -> Result<Json<Value>, Fail> {
    let c = t_cell(&a, &w.tenant)
        .await
        .map_err(|e| refuse(e, "no cell for this tenant"))?;
    begin_resize(&a, c, &w, &b.size).await
}

async fn tenant_cell(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
) -> Result<Json<Value>, Fail> {
    let c = t_cell(&a, &w.tenant)
        .await
        .map_err(|e| refuse(e, "no cell for this tenant"))?;
    let committed = a.committed(c).await;
    done(json!({
        "cell": c.name,
        "size": c.size(),
        "capacity": c.capacity(),
        "committed": committed,
        "sizes": a.sizes,
        "job": job_json(&a, &c.id),
    }))
}

async fn admin_resize(
    State(a): State<Shared>,
    Extension(w): Extension<Who>,
    Path(id): Path<String>,
    Json(b): Json<ResizeIn>,
) -> Result<Json<Value>, Fail> {
    let c = a
        .cells
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "no such cell"))?;
    begin_resize(&a, c, &w, &b.size).await
}

fn tenant_routes() -> Router<Shared> {
    Router::new()
        .route("/summary", get(t_summary))
        .route("/endpoints", get(t_endpoints))
        .route("/audit", get(t_audit))
        .route("/events", get(t_events))
        .route("/policy", get(t_policy))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: dash <dash.toml>")?;
    let mut file: DashFile =
        toml::from_str(&common::expand::env_in(&std::fs::read_to_string(&path)?)?)?;
    if let Some(t) = std::env::var(FLEETD_TOKEN_ENV)
        .ok()
        .filter(|t| !t.is_empty())
    {
        file.dash.fleetd_token = t;
    }
    let sessions = Arc::new(Sessions::new(
        file.user,
        Duration::from_secs(file.dash.session_ttl_s),
    ));
    let saved = file
        .dash
        .resize
        .as_ref()
        .map(resize::load)
        .unwrap_or_default();
    let mut cells = Vec::new();
    for c in &file.cell {
        let sim = Settings::load(FsPath::new(&c.sim))?;
        let p = pool(&sim).await;
        let kept = saved
            .sizes
            .get(&c.id)
            .and_then(|n| file.size.iter().find(|s| &s.name == n));
        let live = kept.map_or(
            resize::Live {
                size: c.size.clone(),
                capacity: c.capacity,
                instances: sim.run.epm_instances,
            },
            |k| resize::Live {
                size: k.name.clone(),
                capacity: k.capacity,
                instances: k.instances,
            },
        );
        cells.push(Cell {
            name: c.name.clone(),
            id: c.id.clone(),
            config: c.sim.clone(),
            live: std::sync::RwLock::new(live),
            region: sim.home.as_ref().and_then(|h| h.run.region_id.clone()),
            sim,
            pool: p,
        });
    }
    let listen = file.dash.listen.clone();
    let global = file
        .dash
        .global
        .as_ref()
        .map(global::Global::connect)
        .transpose()?;
    let app = Arc::new(App {
        cells,
        sizes: file.size,
        jobs: std::sync::Mutex::new(BTreeMap::new()),
        saved: std::sync::Mutex::new(saved),
        global,
        cfg: file.dash,
        sessions: sessions.clone(),
    });
    let g = |need| {
        from_fn_with_state(
            Gate {
                sessions: sessions.clone(),
                need,
            },
            gate,
        )
    };
    let reads = Router::new()
        .route("/overview", get(admin_overview))
        .route("/tenants", get(admin_tenants))
        .route("/cells", get(admin_cells))
        .route("/regions", get(admin_regions))
        .route("/enrolments", get(admin_enrolments))
        .route("/series", get(admin_series))
        .route("/events", get(admin_events))
        .route("/audit", get(admin_audit))
        .route("/event-names", get(eki_event_names))
        .route("/fleets", get(fleets))
        .nest("/t", tenant_routes())
        .layer(g(Need::DashAdmin));
    let writes = Router::new()
        .route("/tenants", post(create_tenant))
        .route("/tenants/{tenant}", delete(delete_tenant))
        .route("/provision", post(provision))
        .route("/preregister", post(preregister))
        .route("/preregister/{pre}/start", post(preregister_start))
        .route("/preregister/{pre}/credential", post(admin_credential))
        .route("/act", post(act))
        .route("/cells/{id}/resize", post(admin_resize))
        .route("/policy", post(publish_policy))
        .route("/base-policy", get(base_policy_route))
        .route("/fleets/{id}", delete(stop_fleet))
        .layer(g(Need::DashWrite));
    let tenant = tenant_routes()
        .route("/policy", post(publish_own_policy))
        .route("/groups", get(tenant_groups))
        .route("/preregister", post(tenant_preregister))
        .route("/enrolments", get(tenant_enrolments))
        .route("/enrolments/{pre}/credential", post(tenant_credential))
        .route("/enrolments/{pre}/start", post(tenant_start))
        .route("/cell", get(tenant_cell))
        .route("/resize", post(tenant_resize))
        .layer(g(Need::DashTenant));
    let eki = Router::new()
        .route("/overview", get(eki_overview))
        .route("/keysets", get(eki_keysets))
        .route("/low", get(eki_low))
        .route("/refused", get(eki_refused))
        .route("/audit", get(admin_audit))
        .route("/event-names", get(eki_event_names))
        .route("/regional", get(eki_regional))
        .route("/series", get(eki_series))
        .route("/events", get(eki_events))
        .route("/cells", get(admin_cells))
        .layer(g(Need::Eki));
    let who = Router::new().route("/me", get(me)).layer(g(Need::Any));
    let router = Router::new()
        .route("/api/login", post(login))
        .nest("/api", who)
        .nest("/api/admin", reads.merge(writes))
        .nest("/api/tenant", tenant)
        .nest("/api/eki", eki)
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    println!("dash listening on {listen}");
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(ver: u64, keepalive: u64, peers: Value) -> Value {
        json!({"ver": ver, "issued_at": ver * 10, "keepalive_s": keepalive, "auth": {"max_failures": 5}, "peers": peers})
    }

    #[test]
    fn same() {
        let a = bundle(1, 60, json!([]));
        assert!(diff(&a, &bundle(2, 60, json!([]))).is_empty());
    }

    #[test]
    fn scalar() {
        let c = diff(&bundle(1, 60, json!([])), &bundle(2, 45, json!([])));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0]["field"], "keepalive_s");
        assert_eq!(c[0]["before"], "60");
        assert_eq!(c[0]["after"], "45");
    }

    #[test]
    fn peers() {
        let rule = json!({"from": "a", "to": "b", "allow": true, "idle_s": null});
        let added = diff(
            &bundle(1, 60, json!([])),
            &bundle(2, 60, json!([rule.clone()])),
        );
        assert_eq!(added[0]["kind"], "added");
        assert_eq!(added[0]["after"], "a to b, allowed");
        let gone = diff(&bundle(2, 60, json!([rule])), &bundle(3, 60, json!([])));
        assert_eq!(gone[0]["kind"], "removed");
    }

    fn current() -> PolicyBundle {
        let cfg = Settings::parse(include_str!("../../../config/lab-1k.toml"), "lab-1k").unwrap();
        let mut b = common::policy::from_settings(&cfg, "t", 1);
        b.peers = vec![PeerRule {
            from: "staff".into(),
            to: "staff".into(),
            allow: true,
            idle_s: None,
        }];
        b
    }

    fn none() -> PolicyIn {
        PolicyIn::default()
    }

    #[test]
    fn unchanged() {
        let cur = current();
        let same = PolicyIn {
            keepalive_s: Some(cur.keepalive_s),
            max_failures: Some(cur.auth.max_failures),
            ..none()
        };
        assert!(make_change(&cur, &same).unwrap() == PolicyChange::default());
    }

    #[test]
    fn edits() {
        let cur = current();
        let b = PolicyIn {
            keepalive_s: Some(45),
            max_failures: Some(3),
            ..none()
        };
        let c = make_change(&cur, &b).unwrap();
        assert_eq!(c.keepalive_s, Some(45));
        assert_eq!(c.auth.unwrap().max_failures, 3);
        assert!(c.keys.is_none());
    }

    #[test]
    fn bounds() {
        let cur = current();
        let low = PolicyIn {
            keepalive_s: Some(*KEEPALIVE_S.start() - 1),
            ..none()
        };
        assert!(make_change(&cur, &low).is_err());
        let high = PolicyIn {
            key_ttl_s: Some(*KEY_TTL_S.end() + 1),
            ..none()
        };
        assert!(make_change(&cur, &high).is_err());
    }

    #[test]
    fn rules() {
        let cur = current();
        let add = vec![
            PeerIn {
                from: "staff".into(),
                to: "staff".into(),
                allow: Some(true),
            },
            PeerIn {
                from: "staff".into(),
                to: "servers".into(),
                allow: Some(false),
            },
        ];
        let c = make_change(
            &cur,
            &PolicyIn {
                peers: Some(add),
                ..none()
            },
        )
        .unwrap();
        assert_eq!(c.peers.unwrap().len(), 2);
        let bad = vec![PeerIn {
            from: "Bad Name".into(),
            to: "x".into(),
            allow: None,
        }];
        assert!(make_change(
            &cur,
            &PolicyIn {
                peers: Some(bad),
                ..none()
            }
        )
        .is_err());
    }
}
