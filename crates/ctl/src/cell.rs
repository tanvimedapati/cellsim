use common::client::HttpClient;
use common::config::Settings;
use common::pki::{CLIENTS_CA, POLICY_PUB};
use eki_stub::seed::SEED_FILE;
use scenarios::checks::CheckResult;
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Executor};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type Fail = Box<dyn std::error::Error>;

const DB_HOST: &str = "127.0.0.1";
const PROGRAMS: [&str; 4] = ["rcp-stub", "eki-stub", "cpol", "cgw"];
const REGIONAL: [&str; 2] = ["rcp-stub", "eki-stub"];
const EPM: &str = "epm";
const START_GAP: Duration = Duration::from_secs(2);
const STOP_WAIT: Duration = Duration::from_secs(2);
const SAMPLE_EVERY: Duration = Duration::from_secs(60);
const METRICS_WAIT: Duration = Duration::from_secs(5);
const PIDS_FILE: &str = "pids";
const SELF_TAG: &str = "ctl";
const OLD_DIR: &str = "old";
const ROTATED: [&str; 2] = ["fleet", "reg"];
const TRUNCATE: &str =
    "TRUNCATE audit, kauth, key_sets, endpoints, policy_bundles RESTART IDENTITY CASCADE";
const PS_PROGRAMS: &str = "epm,cgw,cpol,rcp-stub,eki-stub,ctl";
const INSTANCE_NET: u8 = 1;
const HAPROXY_NAME: &str = "cellsim-haproxy";
const HAPROXY_IMAGE: &str = "haproxy:lts";
const HAPROXY_CONF: &str = "haproxy.cfg";
const HAPROXY_MAXCONN: u32 = 100_000;
const HAPROXY_CONNECT_S: u32 = 5;
const HAPROXY_IDLE_S: u32 = 3600;
const OPEN_FILES: u32 = 65_536;
const RAISE_LIMIT: &str = "ulimit -n \"$0\" && exec \"$@\"";
const DAY_S: u64 = 86_400;
const HOUR_S: u64 = 3600;
const MIN_S: u64 = 60;
pub const CHECKS_FILE: &str = "checks.txt";
pub const USAGE_FILE: &str = "usage.log";

pub fn epm_ips(instances: u8) -> Vec<Ipv4Addr> {
    if instances <= 1 {
        return vec![Ipv4Addr::LOCALHOST];
    }
    (1..=instances)
        .map(|i| Ipv4Addr::new(127, 0, INSTANCE_NET, i))
        .collect()
}

pub fn haproxy_conf(host: IpAddr, port: u16, backends: &[Ipv4Addr]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "global\n    maxconn {HAPROXY_MAXCONN}\n");
    let _ = writeln!(
        s,
        "defaults\n    mode tcp\n    timeout connect {HAPROXY_CONNECT_S}s\n    timeout client {HAPROXY_IDLE_S}s\n    timeout server {HAPROXY_IDLE_S}s\n"
    );
    let _ = writeln!(
        s,
        "frontend ep\n    bind {host}:{port}\n    default_backend epms\n"
    );
    let _ = writeln!(s, "backend epms\n    balance leastconn");
    for (i, ip) in backends.iter().enumerate() {
        let _ = writeln!(s, "    server epm{} {ip}:{port}", i + 1);
    }
    s
}

pub fn clock(now_s: u64) -> String {
    let day = now_s % DAY_S;
    format!(
        "{:02}:{:02}:{:02}",
        day / HOUR_S,
        day % HOUR_S / MIN_S,
        day % MIN_S
    )
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct Cell {
    cfg: Settings,
    config: PathBuf,
    out: PathBuf,
    bin: PathBuf,
    run: PathBuf,
    kids: Vec<(String, Child)>,
}

impl Cell {
    pub fn new(cfg: Settings, config: &Path, out: &Path) -> Result<Self, Fail> {
        let exe = std::env::current_exe()?;
        let bin = exe.parent().ok_or("no program folder")?.to_path_buf();
        let run = PathBuf::from(&cfg.run.data_dir);
        std::fs::create_dir_all(out)?;
        std::fs::create_dir_all(run.join(OLD_DIR))?;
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
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.haproxy_name()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    pub fn rotate(&self) -> Result<(), Fail> {
        let stamp = now_s();
        for d in ROTATED {
            let from = self.run.join(d);
            if from.exists() {
                std::fs::rename(&from, self.run.join(OLD_DIR).join(format!("{d}-{stamp}")))?;
            }
        }
        Ok(())
    }

    pub async fn clear(&self) -> Result<(), Fail> {
        let mut pg = PgConnectOptions::new()
            .host(DB_HOST)
            .port(self.cfg.db.pg_port)
            .username(&self.cfg.db.pg_user)
            .database(&self.cfg.db.cell_db)
            .connect()
            .await?;
        pg.execute(TRUNCATE).await?;
        self.flush_cache().await
    }

    pub async fn flush_cache(&self) -> Result<(), Fail> {
        let client = redis::Client::open(format!("redis://{DB_HOST}:{}", self.cfg.db.redis_port))?;
        let mut conn = client.get_multiplexed_async_connection().await?;
        redis::cmd("FLUSHALL").query_async::<()>(&mut conn).await?;
        Ok(())
    }

    fn spawn(&mut self, name: &str, tag: &str, extra: Option<String>) -> Result<(), Fail> {
        let log = File::create(self.out.join(format!("{tag}.log")))?;
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(RAISE_LIMIT)
            .arg(OPEN_FILES.to_string())
            .arg(self.bin.join(name))
            .arg(&self.config);
        if let Some(e) = extra {
            cmd.arg(e);
        }
        let child = cmd
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?;
        let mut pids = OpenOptions::new().append(true).open(self.pids())?;
        writeln!(pids, "{tag} {}", child.id())?;
        self.kids.push((tag.to_string(), child));
        std::thread::sleep(START_GAP);
        Ok(())
    }

    fn sync_home(&self) -> Result<(), Fail> {
        let Some(home) = &self.cfg.home else {
            return Ok(());
        };
        let from = Path::new(&home.tls.dir);
        let to = Path::new(&self.cfg.tls.dir);
        for name in [CLIENTS_CA, POLICY_PUB] {
            std::fs::copy(from.join(name), to.join(name))
                .map_err(|e| format!("region is not up, no {name}: {e}"))?;
        }
        std::fs::create_dir_all(&self.cfg.run.data_dir)?;
        let seed = Path::new(&home.run.data_dir).join(SEED_FILE);
        std::fs::copy(&seed, Path::new(&self.cfg.run.data_dir).join(SEED_FILE))
            .map_err(|e| format!("region is not up, no {SEED_FILE}: {e}"))?;
        Ok(())
    }

    pub fn start(&mut self) -> Result<(), Fail> {
        std::fs::copy(&self.config, self.out.join("config.toml"))?;
        self.sync_home()?;
        let mut pids = OpenOptions::new().append(true).open(self.pids())?;
        writeln!(pids, "{SELF_TAG} {}", std::process::id())?;
        let own = self.cfg.home.is_none();
        for p in PROGRAMS.iter().filter(|p| own || !REGIONAL.contains(p)) {
            self.spawn(p, p, None)?;
        }
        let ips = epm_ips(self.cfg.run.epm_instances);
        for (i, ip) in ips.iter().enumerate() {
            let tag = if ips.len() == 1 {
                EPM.to_string()
            } else {
                format!("{EPM}-{}", i + 1)
            };
            let bind = if ips.len() == 1 {
                self.cfg.run.epm_host
            } else {
                IpAddr::V4(*ip)
            };
            self.spawn(EPM, &tag, Some(bind.to_string()))?;
        }
        if ips.len() > 1 {
            self.haproxy(&ips)?;
        }
        Ok(())
    }

    fn haproxy_name(&self) -> String {
        format!("{HAPROXY_NAME}-{}", self.cfg.run.cell_id)
    }

    fn haproxy(&self, ips: &[Ipv4Addr]) -> Result<(), Fail> {
        let conf = self.out.join(HAPROXY_CONF).canonicalize().or_else(|_| {
            let p = self.out.join(HAPROXY_CONF);
            std::fs::write(
                &p,
                haproxy_conf(self.cfg.run.epm_host, self.cfg.ports.epm_https, ips),
            )?;
            p.canonicalize()
        })?;
        let ok = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &self.haproxy_name(),
                "--network",
                "host",
            ])
            .arg("-v")
            .arg(format!(
                "{}:/usr/local/etc/haproxy/haproxy.cfg:ro",
                conf.display()
            ))
            .arg(HAPROXY_IMAGE)
            .stdout(Stdio::null())
            .status()?
            .success();
        if ok {
            std::thread::sleep(START_GAP);
            Ok(())
        } else {
            Err("haproxy did not start".into())
        }
    }

    pub fn sample(&self) {
        let line = Command::new("ps")
            .args(["-o", "comm=,rss=,pcpu=", "-C", PS_PROGRAMS])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).replace('\n', ";"))
            .unwrap_or_default();
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.out.join(USAGE_FILE))
        {
            let _ = writeln!(f, "{} {line}", clock(now_s()));
        }
    }

    pub async fn watch(&self, until: impl std::future::Future<Output = ()>) {
        tokio::pin!(until);
        loop {
            self.sample();
            tokio::select! {
                () = &mut until => return,
                () = tokio::time::sleep(SAMPLE_EVERY) => {}
            }
        }
    }

    pub async fn metrics(&self) {
        let p = &self.cfg.ports;
        let mut ports = vec![
            p.metrics_epm,
            p.metrics_cgw,
            p.metrics_cpol,
            p.metrics_rcp,
            p.metrics_eki,
            p.metrics_sim,
        ];
        ports.dedup();
        let ips = epm_ips(self.cfg.run.epm_instances);
        for (port, ip) in ports.iter().flat_map(|port| {
            if *port == p.metrics_epm {
                ips.iter().map(|ip| (*port, *ip)).collect::<Vec<_>>()
            } else {
                vec![(*port, Ipv4Addr::LOCALHOST)]
            }
        }) {
            let http = HttpClient::plain(SocketAddr::from((ip, port)), METRICS_WAIT);
            if let Ok(raw) = http.get("/metrics").await {
                let name = if port == p.metrics_epm && ips.len() > 1 {
                    format!("metrics-{port}-{ip}.txt")
                } else {
                    format!("metrics-{port}.txt")
                };
                let _ = std::fs::write(self.out.join(name), &raw.body);
            }
        }
    }

    pub fn stop(&mut self) {
        for (_, k) in &mut self.kids {
            let _ = k.kill();
        }
        for (_, k) in &mut self.kids {
            let _ = k.wait();
        }
        self.kids.clear();
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.haproxy_name()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::write(self.pids(), "");
    }

    pub fn finish(&self, lines: &[String], status: i32) -> Result<(), Fail> {
        let mut f = File::create(self.out.join(CHECKS_FILE))?;
        for l in lines {
            writeln!(f, "{l}")?;
        }
        writeln!(f, "exit status {status}")?;
        Ok(())
    }
}

pub fn lines_of(results: &[CheckResult]) -> Vec<String> {
    results.iter().map(CheckResult::line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_ip() {
        assert_eq!(epm_ips(1), vec![Ipv4Addr::LOCALHOST]);
        assert_eq!(epm_ips(0), vec![Ipv4Addr::LOCALHOST]);
    }

    #[test]
    fn many_ips() {
        let ips = epm_ips(3);
        assert_eq!(ips.len(), 3);
        assert_eq!(ips[2], Ipv4Addr::new(127, 0, 1, 3));
    }

    #[test]
    fn conf() {
        let c = haproxy_conf(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 18701, &epm_ips(2));
        assert!(c.contains("bind 10.0.0.5:18701"));
        assert!(c.contains("server epm2 127.0.1.2:18701"));
        assert!(c.contains("mode tcp"));
    }

    #[test]
    fn hours() {
        assert_eq!(clock(DAY_S + 3 * HOUR_S + 4 * MIN_S + 5), "03:04:05");
    }
}
