use axum::extract::{Path, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const BEARER: &str = "Bearer ";
const TOKEN_ENV: &str = "FLEETD_TOKEN";
const PLACEHOLDER_TOKEN: &str = "change-me-fleet";
const SEED_FILE: &str = "eki.seed";
const TOKENS_FILE: &str = "tokens.txt";
const RESULT_FILE: &str = "results.json";
const LOG_FILE: &str = "fleet.log";
const RAISE_LIMIT: &str = "ulimit -n \"$0\" && exec \"$@\"";
const TAIL_BYTES: u64 = 600;
const PORT_SPAN: u16 = 400;
const STATE_FILE: &str = "fleet.json";
const PROC_ROOT: &str = "/proc";

#[derive(Deserialize)]
struct Cfg {
    fleetd: Daemon,
    cell: Vec<CellCfg>,
}

#[derive(Deserialize)]
struct Daemon {
    listen: String,
    token: String,
    bin: String,
    work: String,
    open_files: u32,
    duration_s: u64,
    metrics_base: u16,
    max_fleet: usize,
}

#[derive(Deserialize, Clone)]
struct CellCfg {
    id: String,
    config: String,
}

#[derive(Deserialize)]
struct Start {
    id: String,
    cell: String,
    tenant: String,
    epm: String,
    tokens: Vec<String>,
    every_s: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Info {
    id: String,
    cell: String,
    tenant: String,
    count: usize,
    epm: String,
    started_s: u64,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    info: Info,
    port: u16,
    pid: u32,
}

enum Proc {
    Own(Child),
    Adopted(u32),
}

impl Proc {
    fn pid(&self) -> Option<u32> {
        match self {
            Proc::Own(c) => c.id(),
            Proc::Adopted(p) => Some(*p),
        }
    }

    fn alive(&mut self, bin: &str) -> (bool, Option<i32>) {
        match self {
            Proc::Own(c) => {
                let exit = c.try_wait().ok().flatten();
                (exit.is_none(), exit.and_then(|e| e.code()))
            }
            Proc::Adopted(p) => (pid_alive(*p, bin), None),
        }
    }

    async fn kill(&mut self) {
        match self {
            Proc::Own(c) => {
                let _ = c.kill().await;
            }
            Proc::Adopted(p) => {
                let _ = Command::new("kill").arg(p.to_string()).status().await;
            }
        }
    }
}

fn pid_alive(pid: u32, bin: &str) -> bool {
    std::fs::read(format!("{PROC_ROOT}/{pid}/cmdline"))
        .map(|raw| String::from_utf8_lossy(&raw).contains(bin))
        .unwrap_or(false)
}

fn adopt(work: &str, bin: &str) -> HashMap<String, Running> {
    let mut out = HashMap::new();
    let Ok(dirs) = std::fs::read_dir(work) else {
        return out;
    };
    for entry in dirs.flatten() {
        let dir = entry.path();
        let Ok(text) = std::fs::read_to_string(dir.join(STATE_FILE)) else {
            continue;
        };
        let Ok(saved) = serde_json::from_str::<Saved>(&text) else {
            continue;
        };
        if pid_alive(saved.pid, bin) {
            out.insert(
                saved.info.id.clone(),
                Running {
                    port: saved.port,
                    info: saved.info,
                    proc: Proc::Adopted(saved.pid),
                    dir,
                },
            );
        }
    }
    out
}

struct Running {
    port: u16,
    info: Info,
    proc: Proc,
    dir: PathBuf,
}

struct App {
    cfg: Cfg,
    fleets: Mutex<HashMap<String, Running>>,
}

type Shared = Arc<App>;
type Fail = (StatusCode, String);

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn bad<E: std::fmt::Display>(e: E) -> Fail {
    (StatusCode::BAD_REQUEST, e.to_string())
}

fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

async fn guard(State(a): State<Shared>, req: Request, next: Next) -> Result<Response, StatusCode> {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix(BEARER))
        .is_some_and(|t| same(t, &a.cfg.fleetd.token));
    if ok {
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn fleet_config(template: &str, dir: &FsPath, metrics: u16) -> Result<(PathBuf, PathBuf), Fail> {
    let text = std::fs::read_to_string(template).map_err(bad)?;
    let mut doc: toml::Table = text.parse().map_err(bad)?;
    let seed_src = doc
        .get("run")
        .and_then(|r| r.get("data_dir"))
        .and_then(|d| d.as_str())
        .map(|d| PathBuf::from(d).join(SEED_FILE))
        .ok_or_else(|| bad("template has no run.data_dir"))?;
    std::fs::create_dir_all(dir).map_err(bad)?;
    std::fs::copy(&seed_src, dir.join(SEED_FILE))
        .map_err(|e| bad(format!("seed {}: {e}", seed_src.display())))?;
    let run = doc
        .get_mut("run")
        .and_then(|r| r.as_table_mut())
        .ok_or_else(|| bad("no [run]"))?;
    run.insert(
        "data_dir".into(),
        toml::Value::String(dir.display().to_string()),
    );
    let ports = doc
        .get_mut("ports")
        .and_then(|r| r.as_table_mut())
        .ok_or_else(|| bad("no [ports]"))?;
    ports.insert(
        "metrics_sim".into(),
        toml::Value::Integer(i64::from(metrics)),
    );
    let path = dir.join("fleet.toml");
    std::fs::write(&path, doc.to_string()).map_err(bad)?;
    Ok((path, dir.join(SEED_FILE)))
}

fn free_port(base: u16, used: impl Iterator<Item = u16>) -> Option<u16> {
    let taken: Vec<u16> = used.collect();
    (base..base.saturating_add(PORT_SPAN)).find(|p| !taken.contains(p))
}

async fn start(State(a): State<Shared>, Json(q): Json<Start>) -> Result<Json<Info>, Fail> {
    let d = &a.cfg.fleetd;
    if !safe(&q.id) || q.tokens.is_empty() || q.tokens.len() > d.max_fleet {
        return Err(bad("bad fleet id or token count"));
    }
    let cell = a
        .cfg
        .cell
        .iter()
        .find(|c| c.id == q.cell)
        .ok_or_else(|| bad("unknown cell"))?;
    let mut all = a.fleets.lock().await;
    if all.contains_key(&q.id) {
        return Err((StatusCode::CONFLICT, "fleet id in use".into()));
    }
    let dir = PathBuf::from(&d.work).join(&q.id);
    let metrics = free_port(d.metrics_base, all.values().map(|r| r.port))
        .ok_or_else(|| bad("no free metrics port"))?;
    let (cfg_path, _) = fleet_config(&cell.config, &dir, metrics)?;
    let tokens = dir.join(TOKENS_FILE);
    std::fs::write(&tokens, q.tokens.join("\n")).map_err(bad)?;
    let log = std::fs::File::create(dir.join(LOG_FILE)).map_err(bad)?;
    let err = log.try_clone().map_err(bad)?;
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        RAISE_LIMIT,
        &d.open_files.to_string(),
        &d.bin,
        "fleet",
    ])
    .arg(&cfg_path)
    .arg(&q.epm)
    .arg(&tokens)
    .arg(q.tokens.len().to_string())
    .arg(d.duration_s.to_string())
    .arg(dir.join(RESULT_FILE));
    if let Some(e) = q.every_s {
        cmd.arg(e.to_string());
    }
    let child = cmd
        .stdout(log)
        .stderr(err)
        .kill_on_drop(false)
        .process_group(0)
        .spawn()
        .map_err(bad)?;
    let info = Info {
        id: q.id.clone(),
        cell: q.cell,
        tenant: q.tenant,
        count: q.tokens.len(),
        epm: q.epm,
        started_s: now_s(),
    };
    let saved = Saved {
        info: info.clone(),
        port: metrics,
        pid: child.id().unwrap_or_default(),
    };
    std::fs::write(
        dir.join(STATE_FILE),
        serde_json::to_string(&saved).map_err(bad)?,
    )
    .map_err(bad)?;
    all.insert(
        q.id,
        Running {
            port: metrics,
            info: info.clone(),
            proc: Proc::Own(child),
            dir,
        },
    );
    Ok(Json(info))
}

fn tail(dir: &FsPath) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(dir.join(LOG_FILE)) else {
        return String::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)));
    let mut s = String::new();
    let _ = f.read_to_string(&mut s);
    s.lines()
        .rev()
        .find(|l| l.contains("connected"))
        .unwrap_or("")
        .trim()
        .to_string()
}

async fn list(State(a): State<Shared>) -> Json<serde_json::Value> {
    let mut all = a.fleets.lock().await;
    let mut out = Vec::new();
    for r in all.values_mut() {
        let (alive, exit) = r.proc.alive(&a.cfg.fleetd.bin);
        out.push(serde_json::json!({"info": r.info, "alive": alive, "exit": exit, "pid": r.proc.pid(), "last": tail(&r.dir)}));
    }
    Json(serde_json::json!({"fleets": out, "now": now_s()}))
}

async fn stop(State(a): State<Shared>, Path(id): Path<String>) -> Result<StatusCode, StatusCode> {
    let mut all = a.fleets.lock().await;
    let mut r = all.remove(&id).ok_or(StatusCode::NOT_FOUND)?;
    r.proc.kill().await;
    let _ = std::fs::remove_file(r.dir.join(STATE_FILE));
    Ok(StatusCode::NO_CONTENT)
}

async fn health() -> &'static str {
    "ok"
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: fleetd <fleetd.toml>")?;
    let mut cfg: Cfg = toml::from_str(&common::expand::env_in(&std::fs::read_to_string(path)?)?)?;
    if let Some(t) = std::env::var(TOKEN_ENV).ok().filter(|t| !t.is_empty()) {
        cfg.fleetd.token = t;
    }
    if cfg.fleetd.token == PLACEHOLDER_TOKEN {
        println!("fleetd warning : the token is the placeholder, set {TOKEN_ENV}");
    }
    let listen = cfg.fleetd.listen.clone();
    let adopted = adopt(&cfg.fleetd.work, &cfg.fleetd.bin);
    println!("fleetd adopted {} running fleets", adopted.len());
    let app = Arc::new(App {
        cfg,
        fleets: Mutex::new(adopted),
    });
    let router = Router::new()
        .route("/fleets", post(start).get(list))
        .route("/fleets/{id}", delete(stop))
        .layer(from_fn_with_state(app.clone(), guard))
        .route("/health", get(health))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    println!("fleetd listening on {listen}");
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: &str = "[run]\ndata_dir = \"/old\"\n[ports]\nmetrics_sim = 1\n";

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fleetd-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(d.join("src")).unwrap();
        d
    }

    fn saved(id: &str, pid: u32, port: u16) -> String {
        let info = Info {
            id: id.into(),
            cell: "c".into(),
            tenant: "t".into(),
            count: 3,
            epm: "h:1".into(),
            started_s: 7,
        };
        serde_json::to_string(&Saved { info, port, pid }).unwrap()
    }

    #[test]
    fn adopts_live() {
        let root = scratch("adopt");
        let me = std::env::current_exe().unwrap();
        let live = root.join("live");
        let dead = root.join("dead");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::write(
            live.join(STATE_FILE),
            saved("live", std::process::id(), 19501),
        )
        .unwrap();
        std::fs::write(dead.join(STATE_FILE), saved("dead", u32::MAX, 19502)).unwrap();
        let got = adopt(root.to_str().unwrap(), me.to_str().unwrap());
        assert_eq!(got.len(), 1);
        assert_eq!(got["live"].port, 19501);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ignores_other_process() {
        let root = scratch("other");
        let dir = root.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(STATE_FILE), saved("f", std::process::id(), 1)).unwrap();
        assert!(adopt(root.to_str().unwrap(), "/no/such/sim-ep").is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ports() {
        assert_eq!(free_port(100, [100, 101, 103].into_iter()), Some(102));
        assert_eq!(free_port(100, std::iter::empty()), Some(100));
        assert_eq!(
            free_port(100, (100..100 + PORT_SPAN).collect::<Vec<_>>().into_iter()),
            None
        );
    }

    #[test]
    fn ids() {
        assert!(safe("veltris-17"));
        assert!(!safe("../x"));
        assert!(!safe(""));
    }

    #[test]
    fn rewrite() {
        let root = scratch("rewrite");
        let src = root.join("src");
        std::fs::write(src.join(SEED_FILE), "seed").unwrap();
        let tpl = root.join("tpl.toml");
        std::fs::write(&tpl, TEMPLATE.replace("/old", src.to_str().unwrap())).unwrap();
        let dir = root.join("fleet");
        let (cfg, _) = fleet_config(tpl.to_str().unwrap(), &dir, 19501).unwrap();
        let doc: toml::Table = std::fs::read_to_string(cfg).unwrap().parse().unwrap();
        assert_eq!(doc["ports"]["metrics_sim"].as_integer(), Some(19501));
        assert_eq!(doc["run"]["data_dir"].as_str(), dir.to_str());
        assert!(dir.join(SEED_FILE).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_seed() {
        let root = scratch("seedless");
        let tpl = root.join("tpl.toml");
        std::fs::write(
            &tpl,
            TEMPLATE.replace("/old", root.join("src").to_str().unwrap()),
        )
        .unwrap();
        assert!(fleet_config(tpl.to_str().unwrap(), &root.join("f"), 1).is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
