use crate::control::{Control, ControlError};
use proto::regional::{CellInfo, ControlKind};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

pub type Connect = Box<dyn Fn(&str) -> Result<Box<dyn Control>, ControlError> + Send + Sync>;

struct Member {
    info: CellInfo,
    link: Box<dyn Control>,
}

pub struct CellRouter {
    connect: Connect,
    members: Mutex<HashMap<String, Member>>,
}

impl CellRouter {
    pub fn new(connect: Connect) -> Self {
        Self {
            connect,
            members: Mutex::new(HashMap::new()),
        }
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
            .filter(|m| m.info.serves(tenant) && cell.is_none_or(|c| m.info.cell == c))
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
        self.lock().get(cell).is_some_and(|m| m.info.serves(tenant))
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
            },
        );
        Ok(())
    }

    fn cells(&self) -> Vec<CellInfo> {
        let mut v: Vec<CellInfo> = self.lock().values().map(|m| m.info.clone()).collect();
        v.sort_by(|a, b| a.cell.cmp(&b.cell));
        v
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
}
