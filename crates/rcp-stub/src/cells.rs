use crate::control::{Control, ControlError};
use proto::regional::{CellInfo, ControlKind};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const TENANTS_FILE: &str = "tenants.json";
const TENANT_MAX: usize = 63;
const SAVE_SUFFIX: &str = "tmp";

pub type Connect = Box<dyn Fn(&str) -> Result<Box<dyn Control>, ControlError> + Send + Sync>;

struct Member {
    info: CellInfo,
    link: Box<dyn Control>,
    seen: Instant,
}

struct Strict {
    file: PathBuf,
    tenants: Mutex<BTreeMap<String, String>>,
}

pub struct CellRouter {
    connect: Connect,
    members: Mutex<HashMap<String, Member>>,
    strict: Option<Strict>,
    silent_after: Duration,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= TENANT_MAX
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl CellRouter {
    pub fn new(connect: Connect) -> Self {
        Self {
            connect,
            members: Mutex::new(HashMap::new()),
            strict: None,
            silent_after: Duration::MAX,
        }
    }

    pub fn silent_after(mut self, after: Duration) -> Self {
        self.silent_after = after;
        self
    }

    pub fn strict(connect: Connect, dir: &Path) -> Result<Self, ControlError> {
        let file = dir.join(TENANTS_FILE);
        let tenants = match std::fs::read_to_string(&file) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|e| ControlError::Store(e.to_string()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(ControlError::Store(e.to_string())),
        };
        Ok(Self {
            connect,
            members: Mutex::new(HashMap::new()),
            strict: Some(Strict {
                file,
                tenants: Mutex::new(tenants),
            }),
            silent_after: Duration::MAX,
        })
    }

    fn routes(&self, info: &CellInfo, tenant: &str) -> bool {
        match &self.strict {
            None => info.serves(tenant),
            Some(s) => s
                .tenants
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(tenant)
                .is_some_and(|c| *c == info.cell),
        }
    }

    fn save(strict: &Strict, map: &BTreeMap<String, String>) -> Result<(), ControlError> {
        let text =
            serde_json::to_vec_pretty(map).map_err(|e| ControlError::Store(e.to_string()))?;
        let tmp = strict.file.with_extension(SAVE_SUFFIX);
        std::fs::write(&tmp, text).map_err(|e| ControlError::Store(e.to_string()))?;
        std::fs::rename(&tmp, &strict.file).map_err(|e| ControlError::Store(e.to_string()))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Member>> {
        self.members.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Control for CellRouter {
    fn send(
        &self,
        kind: ControlKind,
        tenant: &str,
        cell: Option<&str>,
        ep_id: Option<&str>,
        ver: Option<u64>,
    ) -> Result<(), ControlError> {
        let all = self.lock();
        let mut targets: Vec<&Member> = all
            .values()
            .filter(|m| self.routes(&m.info, tenant) && cell.is_none_or(|c| m.info.cell == c))
            .collect();
        targets.sort_by(|a, b| a.info.cell.cmp(&b.info.cell));
        if targets.is_empty() {
            return Err(ControlError::NoCell);
        }
        let mut first = Ok(());
        for m in targets {
            let out = m.link.send(kind, tenant, Some(&m.info.cell), ep_id, ver);
            if first.is_ok() {
                first = out;
            }
        }
        first
    }

    fn serves(&self, tenant: &str, cell: &str) -> bool {
        self.lock()
            .get(cell)
            .is_some_and(|m| self.routes(&m.info, tenant))
    }

    fn join(&self, info: &CellInfo) -> Result<(), ControlError> {
        let mut all = self.lock();
        let link = match all.remove(&info.cell) {
            Some(m) if m.info.control == info.control => m.link,
            _ => (self.connect)(&info.control)?,
        };
        all.insert(
            info.cell.clone(),
            Member {
                info: info.clone(),
                link,
                seen: Instant::now(),
            },
        );
        Ok(())
    }

    fn cells(&self) -> Vec<CellInfo> {
        let mut v: Vec<CellInfo> = self.lock().values().map(|m| m.info.clone()).collect();
        v.sort_by(|a, b| a.cell.cmp(&b.cell));
        v
    }

    fn silent(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .lock()
            .values()
            .filter(|m| m.seen.elapsed() >= self.silent_after)
            .map(|m| m.info.cell.clone())
            .collect();
        v.sort();
        v
    }

    fn known(&self, tenant: &str) -> bool {
        self.strict.as_ref().is_none_or(|s| {
            s.tenants
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(tenant)
        })
    }

    fn assign(&self, tenant: &str, cell: &str) -> Result<(), ControlError> {
        if !valid_name(tenant) {
            return Err(ControlError::BadName);
        }
        if !self.lock().contains_key(cell) {
            return Err(ControlError::UnknownCell);
        }
        let Some(s) = &self.strict else {
            return Ok(());
        };
        let mut map = s.tenants.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = map.clone();
        next.insert(tenant.to_string(), cell.to_string());
        Self::save(s, &next)?;
        *map = next;
        Ok(())
    }

    fn unassign(&self, tenant: &str) -> Result<bool, ControlError> {
        let Some(s) = &self.strict else {
            return Ok(false);
        };
        let mut map = s.tenants.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = map.clone();
        let had = next.remove(tenant).is_some();
        if had {
            Self::save(s, &next)?;
            *map = next;
        }
        Ok(had)
    }

    fn assigned(&self) -> Vec<(String, String)> {
        self.strict.as_ref().map_or_else(Vec::new, |s| {
            s.tenants
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(t, c)| (t.clone(), c.clone()))
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    type Log = Arc<Mutex<Vec<(String, String, Option<String>)>>>;

    struct Tap {
        at: String,
        log: Log,
        down: bool,
    }

    impl Control for Tap {
        fn send(
            &self,
            kind: ControlKind,
            tenant: &str,
            _cell: Option<&str>,
            ep_id: Option<&str>,
            _ver: Option<u64>,
        ) -> Result<(), ControlError> {
            if self.down {
                return Err(ControlError::Down);
            }
            let row = (
                self.at.clone(),
                format!("{kind:?}/{tenant}"),
                ep_id.map(String::from),
            );
            self.log.lock().unwrap().push(row);
            Ok(())
        }
    }

    const DOWN: &str = "down";

    fn router() -> (CellRouter, Log) {
        let log = Log::default();
        let tap = log.clone();
        let connect: Connect = Box::new(move |at| {
            Ok(Box::new(Tap {
                at: at.to_string(),
                log: tap.clone(),
                down: at == DOWN,
            }))
        });
        (CellRouter::new(connect), log)
    }

    fn info(cell: &str, tenant: &str, control: &str) -> CellInfo {
        CellInfo {
            cell: cell.into(),
            tenants: vec![tenant.into()],
            control: control.into(),
        }
    }

    fn any(cell: &str, control: &str) -> CellInfo {
        CellInfo {
            cell: cell.into(),
            tenants: Vec::new(),
            control: control.into(),
        }
    }

    fn two() -> (CellRouter, Log) {
        let (r, log) = router();
        r.join(&info("c1", "T1", "a1")).unwrap();
        r.join(&info("c2", "T1", "a2")).unwrap();
        r.join(&info("c3", "T2", "a3")).unwrap();
        (r, log)
    }

    #[test]
    fn heard_from() {
        let (r, _) = router();
        let r = r.silent_after(Duration::from_secs(60));
        r.join(&info("c1", "T1", "a1")).unwrap();
        assert!(r.silent().is_empty());
    }

    #[test]
    fn gone_quiet() {
        let (r, _) = router();
        let r = r.silent_after(Duration::ZERO);
        r.join(&info("c2", "T1", "a2")).unwrap();
        r.join(&info("c1", "T1", "a1")).unwrap();
        assert_eq!(r.silent(), vec!["c1".to_string(), "c2".to_string()]);
    }

    #[test]
    fn rejoin_clears() {
        let (r, _) = router();
        let r = r.silent_after(Duration::from_millis(30));
        r.join(&info("c1", "T1", "a1")).unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(r.silent().len(), 1);
        r.join(&info("c1", "T1", "a1")).unwrap();
        assert!(r.silent().is_empty());
    }

    #[test]
    fn to_cell() {
        let (r, log) = two();
        r.send(ControlKind::Suspend, "T1", Some("c2"), Some("ep-1"), None)
            .unwrap();
        let got = log.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "a2");
    }

    #[test]
    fn to_tenant() {
        let (r, log) = two();
        r.send(ControlKind::PolicyChanged, "T1", None, None, Some(2))
            .unwrap();
        let at: Vec<String> = log.lock().unwrap().iter().map(|g| g.0.clone()).collect();
        assert_eq!(at, vec!["a1", "a2"]);
    }

    #[test]
    fn other_tenant() {
        let (r, log) = two();
        r.send(ControlKind::PolicyChanged, "T2", None, None, Some(2))
            .unwrap();
        let at: Vec<String> = log.lock().unwrap().iter().map(|g| g.0.clone()).collect();
        assert_eq!(at, vec!["a3"]);
    }

    #[test]
    fn wrong_tenant_cell() {
        let (r, log) = two();
        let e = r.send(ControlKind::Suspend, "T2", Some("c1"), Some("ep-1"), None);
        assert!(matches!(e, Err(ControlError::NoCell)));
        assert!(log.lock().unwrap().is_empty());
    }

    #[test]
    fn no_tenant() {
        let (r, _) = two();
        let e = r.send(ControlKind::PolicyChanged, "T9", None, None, Some(2));
        assert!(matches!(e, Err(ControlError::NoCell)));
    }

    #[test]
    fn serving() {
        let (r, _) = two();
        assert!(r.serves("T1", "c1"));
        assert!(!r.serves("T2", "c1"));
        assert!(!r.serves("T1", "c9"));
    }

    #[test]
    fn replaced() {
        let (r, _) = two();
        r.join(&info("c1", "T2", "a1")).unwrap();
        assert!(r.serves("T2", "c1"));
        assert!(!r.serves("T1", "c1"));
        assert_eq!(r.cells().len(), 3);
    }

    #[test]
    fn wildcard() {
        let (r, log) = router();
        r.join(&any("c1", "a1")).unwrap();
        assert!(r.serves("T7", "c1"));
        r.send(ControlKind::PolicyChanged, "T7", None, None, Some(2))
            .unwrap();
        assert_eq!(log.lock().unwrap()[0].0, "a1");
    }

    #[test]
    fn many_tenants() {
        let (r, _) = router();
        let both = CellInfo {
            cell: "c1".into(),
            tenants: vec!["T1".into(), "T2".into()],
            control: "a1".into(),
        };
        r.join(&both).unwrap();
        assert!(r.serves("T1", "c1") && r.serves("T2", "c1") && !r.serves("T3", "c1"));
    }

    #[test]
    fn again() {
        let (r, _) = two();
        r.join(&info("c1", "T1", "a1")).unwrap();
        assert_eq!(r.cells().len(), 3);
    }

    #[test]
    fn moved() {
        let (r, log) = two();
        r.join(&info("c1", "T1", "a9")).unwrap();
        r.send(ControlKind::Suspend, "T1", Some("c1"), Some("ep-1"), None)
            .unwrap();
        assert_eq!(log.lock().unwrap()[0].0, "a9");
    }

    #[test]
    fn one_down() {
        let (r, log) = router();
        r.join(&info("c1", "T1", DOWN)).unwrap();
        r.join(&info("c2", "T1", "a2")).unwrap();
        let e = r.send(ControlKind::PolicyChanged, "T1", None, None, Some(2));
        assert!(matches!(e, Err(ControlError::Down)));
        assert_eq!(log.lock().unwrap().len(), 1);
    }

    #[test]
    fn listed() {
        let (r, _) = two();
        let names: Vec<String> = r.cells().into_iter().map(|c| c.cell).collect();
        assert_eq!(names, vec!["c1", "c2", "c3"]);
    }

    fn strict_router(dir: &Path) -> (CellRouter, Log) {
        let log = Log::default();
        let tap = log.clone();
        let connect: Connect = Box::new(move |at| {
            Ok(Box::new(Tap {
                at: at.to_string(),
                log: tap.clone(),
                down: false,
            }))
        });
        (CellRouter::strict(connect, dir).unwrap(), log)
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rcp-cells-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn strict_ignores_claims() {
        let dir = scratch("claims");
        let (r, _) = strict_router(&dir);
        r.join(&info("c1", "T1", "a1")).unwrap();
        assert!(!r.serves("T1", "c1"));
        assert!(!r.known("T1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strict_routes_assigned() {
        let dir = scratch("routes");
        let (r, log) = strict_router(&dir);
        r.join(&any("c1", "a1")).unwrap();
        r.join(&any("c2", "a2")).unwrap();
        r.assign("T1", "c2").unwrap();
        assert!(r.known("T1") && r.serves("T1", "c2") && !r.serves("T1", "c1"));
        r.send(ControlKind::PolicyChanged, "T1", None, None, Some(2))
            .unwrap();
        let at: Vec<String> = log.lock().unwrap().iter().map(|g| g.0.clone()).collect();
        assert_eq!(at, vec!["a2"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strict_unknown_cell_and_name() {
        let dir = scratch("refuse");
        let (r, _) = strict_router(&dir);
        r.join(&any("c1", "a1")).unwrap();
        assert!(matches!(
            r.assign("T1", "c9"),
            Err(ControlError::UnknownCell)
        ));
        assert!(matches!(
            r.assign("bad name", "c1"),
            Err(ControlError::BadName)
        ));
        assert!(matches!(r.assign("", "c1"), Err(ControlError::BadName)));
        assert!(r.assigned().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strict_kept() {
        let dir = scratch("kept");
        let (r, _) = strict_router(&dir);
        r.join(&any("c1", "a1")).unwrap();
        r.assign("T1", "c1").unwrap();
        r.assign("T2", "c1").unwrap();
        assert!(r.unassign("T2").unwrap());
        assert!(!r.unassign("T2").unwrap());
        let (again, _) = strict_router(&dir);
        assert_eq!(again.assigned(), vec![("T1".to_string(), "c1".to_string())]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
