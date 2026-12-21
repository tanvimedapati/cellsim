use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const INSTANCES_KEY: &str = "epm_instances";
const STATE_FILE: &str = "sizes.json";
const DOWN: &str = "down";
const RESUME: &str = "resume";

pub const RUNNING: &str = "running";
pub const DONE: &str = "done";
pub const FAILED: &str = "failed";

#[derive(Deserialize, Clone, Serialize, Debug)]
pub struct SizeCfg {
    pub name: String,
    pub capacity: i64,
    pub instances: u8,
}

#[derive(Deserialize, Clone)]
pub struct ResizeCfg {
    pub ctl: String,
    pub workdir: String,
    pub state_dir: String,
    pub cooldown_s: u64,
    pub ready_timeout_s: u64,
    pub poll_ms: u64,
}

#[derive(Clone)]
pub struct Live {
    pub size: String,
    pub capacity: i64,
    pub instances: u8,
}

#[derive(Serialize, Clone)]
pub struct Job {
    pub cell: String,
    pub from: String,
    pub to: String,
    pub state: &'static str,
    pub note: String,
    pub started: u64,
    pub ended: Option<u64>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Saved {
    pub sizes: BTreeMap<String, String>,
    pub last: BTreeMap<String, u64>,
}

pub fn load(cfg: &ResizeCfg) -> Saved {
    std::fs::read_to_string(PathBuf::from(&cfg.state_dir).join(STATE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save(cfg: &ResizeCfg, saved: &Saved) {
    let dir = PathBuf::from(&cfg.state_dir);
    let _ = std::fs::create_dir_all(&dir);
    let tmp = dir.join(format!("{STATE_FILE}.tmp"));
    let text = serde_json::to_string(saved).unwrap_or_default();
    if std::fs::write(&tmp, text).is_ok() {
        if let Err(e) = std::fs::rename(&tmp, dir.join(STATE_FILE)) {
            eprintln!("dash: sizes not saved: {e}");
        }
    }
}

pub fn set_instances(text: &str, n: u8) -> Option<String> {
    let mut found = false;
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            let key = l.split('=').next().unwrap_or("").trim();
            if key == INSTANCES_KEY {
                found = true;
                format!("{INSTANCES_KEY} = {n}")
            } else {
                l.to_string()
            }
        })
        .collect();
    found.then(|| lines.join("\n") + "\n")
}

pub struct Ask<'a> {
    pub sizes: &'a [SizeCfg],
    pub from: &'a str,
    pub to: &'a str,
    pub committed: i64,
    pub busy: bool,
    pub last: Option<u64>,
    pub now: u64,
    pub cooldown_s: u64,
}

pub fn plan(a: &Ask) -> Result<SizeCfg, String> {
    let target = a
        .sizes
        .iter()
        .find(|s| s.name == a.to)
        .ok_or_else(|| format!("{} is not a size", a.to))?;
    if a.from == a.to {
        return Err(format!("the cell is already {}", a.to));
    }
    if a.busy {
        return Err("a resize is already running on this cell".into());
    }
    if a.committed > target.capacity {
        return Err(format!(
            "{} holds {} endpoints, more than {} fits ({})",
            a.from, a.committed, a.to, target.capacity
        ));
    }
    if let Some(at) = a.last {
        let wait = (at + a.cooldown_s).saturating_sub(a.now);
        if wait > 0 {
            return Err(format!(
                "the cell was resized lately, try again in {wait} s"
            ));
        }
    }
    Ok(target.clone())
}

pub struct Spec {
    pub ctl: String,
    pub workdir: String,
    pub config: String,
    pub data_dir: String,
    pub log: PathBuf,
}

async fn ctl(j: &Spec, mode: &str, keep: bool) -> Result<(), String> {
    if let Some(dir) = j.log.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("log folder: {e}"))?;
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&j.log)
        .map_err(|e| format!("log: {e}"))?;
    let err = log.try_clone().map_err(|e| format!("log: {e}"))?;
    let mut cmd = Command::new(&j.ctl);
    cmd.current_dir(&j.workdir)
        .args(["cell", &j.config, &j.data_dir, mode])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err);
    if keep {
        cmd.process_group(0);
        cmd.spawn().map_err(|e| format!("{mode}: {e}"))?;
        return Ok(());
    }
    let st = cmd.status().await.map_err(|e| format!("{mode}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("ctl {mode} failed, see {}", j.log.display()))
    }
}

pub async fn down(j: &Spec) -> Result<(), String> {
    ctl(j, DOWN, false).await
}

pub async fn resume(j: &Spec) -> Result<(), String> {
    ctl(j, RESUME, true).await
}

pub async fn wait_up<F, Fut>(timeout: Duration, poll: Duration, mut up: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < end {
        if up().await {
            return true;
        }
        tokio::time::sleep(poll).await;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes() -> Vec<SizeCfg> {
        ["small", "medium", "large"]
            .iter()
            .zip([100, 300, 1000])
            .zip([1, 1, 2])
            .map(|((n, c), i)| SizeCfg {
                name: n.to_string(),
                capacity: c,
                instances: i,
            })
            .collect()
    }

    fn ask<'a>(s: &'a [SizeCfg], from: &'a str, to: &'a str, committed: i64) -> Ask<'a> {
        Ask {
            sizes: s,
            from,
            to,
            committed,
            busy: false,
            last: None,
            now: 1000,
            cooldown_s: 300,
        }
    }

    #[test]
    fn grows() {
        let s = sizes();
        let t = plan(&ask(&s, "small", "large", 90)).unwrap();
        assert_eq!((t.capacity, t.instances), (1000, 2));
    }

    #[test]
    fn shrinks_when_it_fits() {
        let s = sizes();
        assert!(plan(&ask(&s, "large", "medium", 300)).is_ok());
    }

    #[test]
    fn too_full_to_shrink() {
        let s = sizes();
        let e = plan(&ask(&s, "large", "small", 101)).unwrap_err();
        assert!(e.contains("101"));
    }

    #[test]
    fn same_size() {
        let s = sizes();
        assert!(plan(&ask(&s, "small", "small", 1)).is_err());
    }

    #[test]
    fn unknown_size() {
        let s = sizes();
        assert!(plan(&ask(&s, "small", "huge", 1)).is_err());
    }

    #[test]
    fn one_at_a_time() {
        let s = sizes();
        let mut a = ask(&s, "small", "medium", 1);
        a.busy = true;
        assert!(plan(&a).is_err());
    }

    #[test]
    fn cools_down() {
        let s = sizes();
        let mut a = ask(&s, "small", "medium", 1);
        a.last = Some(900);
        assert!(plan(&a).unwrap_err().contains("200"));
        a.last = Some(700);
        assert!(plan(&a).is_ok());
    }

    #[test]
    fn edits_instances() {
        let t = "[run]\ncell_id = \"c\"\nepm_instances = 1\n\n[ports]\n";
        let r = set_instances(t, 2).unwrap();
        assert!(r.contains("epm_instances = 2"));
        assert!(r.contains("cell_id = \"c\""));
        assert!(set_instances("[run]\n", 2).is_none());
    }

    #[test]
    fn saved_round_trip() {
        let mut s = Saved::default();
        s.sizes.insert("veltris".into(), "large".into());
        let t = serde_json::to_string(&s).unwrap();
        let b: Saved = serde_json::from_str(&t).unwrap();
        assert_eq!(b.sizes["veltris"], "large");
    }
}
