use crate::certs;
use common::config::Settings;
use common::pki::CA_CERT;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub type Fail = Box<dyn std::error::Error>;

const PROGRAMS: [&str; 2] = ["eki-stub", "rcp-stub"];
const START_GAP: Duration = Duration::from_secs(2);
const STOP_WAIT: Duration = Duration::from_secs(2);
const PIDS_FILE: &str = "pids";
const WATCH_EVERY: Duration = Duration::from_secs(1);

pub struct Region {
    cfg: Settings,
    config: PathBuf,
    out: PathBuf,
    bin: PathBuf,
    run: PathBuf,
    kids: Vec<(String, Child)>,
}

impl Region {
    pub fn new(cfg: Settings, config: &Path, out: &Path) -> Result<Self, Fail> {
        if cfg.run.region_id.is_none() {
            return Err("config has no run.region_id, not a region".into());
        }
        let exe = std::env::current_exe()?;
        let bin = exe.parent().ok_or("no program folder")?.to_path_buf();
        let run = PathBuf::from(&cfg.run.data_dir);
        std::fs::create_dir_all(out)?;
        std::fs::create_dir_all(&run)?;
        Ok(Self {
            cfg,
            config: config.to_path_buf(),
            out: out.to_path_buf(),
            bin,
            run,
            kids: Vec::new(),
        })
    }

    fn pids(&self) -> PathBuf {
        self.run.join(PIDS_FILE)
    }

    pub fn stop_old(&self) {
        if let Ok(text) = std::fs::read_to_string(self.pids()) {
            for pid in text.lines().filter_map(|l| l.split_whitespace().nth(1)) {
                let _ = Command::new("kill").arg(pid).status();
            }
            std::thread::sleep(STOP_WAIT);
        }
        let _ = std::fs::write(self.pids(), "");
    }

    pub fn certs(&self) -> Result<(), Fail> {
        let dir = Path::new(&self.cfg.tls.dir);
        if !dir.join(CA_CERT).exists() {
            certs::generate(dir, &self.cfg.run.cell_id)?;
        }
        Ok(())
    }

    fn spawn(&mut self, name: &str) -> Result<(), Fail> {
        let log = File::create(self.out.join(format!("{name}.log")))?;
        let child = Command::new(self.bin.join(name))
            .arg(&self.config)
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?;
        let mut pids = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.pids())?;
        writeln!(pids, "{name} {}", child.id())?;
        self.kids.push((name.to_string(), child));
        std::thread::sleep(START_GAP);
        Ok(())
    }

    pub fn start(&mut self) -> Result<(), Fail> {
        std::fs::copy(&self.config, self.out.join("config.toml"))?;
        for p in PROGRAMS {
            self.spawn(p)?;
        }
        Ok(())
    }

    pub fn dead(&mut self) -> Option<String> {
        for (name, kid) in &mut self.kids {
            if matches!(kid.try_wait(), Ok(Some(_))) {
                return Some(name.clone());
            }
        }
        None
    }

    pub async fn watch(&mut self, until: impl std::future::Future<Output = ()>) -> Option<String> {
        tokio::pin!(until);
        loop {
            tokio::select! {
                () = &mut until => return None,
                () = tokio::time::sleep(WATCH_EVERY) => {
                    if let Some(name) = self.dead() {
                        return Some(name);
                    }
                }
            }
        }
    }

    pub fn stop(&mut self) {
        for (_, k) in &mut self.kids {
            let _ = k.kill();
            let _ = k.wait();
        }
        self.kids.clear();
        let _ = std::fs::write(self.pids(), "");
    }

    pub fn id(&self) -> &str {
        self.cfg.run.region_id.as_deref().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CELL_CONFIG: &str = include_str!("../../../config/cells/veltris.toml");

    #[test]
    fn not_a_cell() {
        let cfg = Settings::parse(CELL_CONFIG, "cell").unwrap();
        let out = std::env::temp_dir().join(format!("region-out-{}", std::process::id()));
        assert!(Region::new(cfg, Path::new("x"), &out).is_err());
        assert!(!out.exists());
    }
}
