use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

pub const MAX_NAME: usize = 63;
const PRE_PREFIX: &str = "pre-";
const PRE_DIGITS: usize = 4;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("name must be 1 to {MAX_NAME} characters of a-z, 0-9 and -")]
    BadName,
    #[error("address must be host:port as an IP and port")]
    BadAddress,
    #[error("tenant already exists")]
    Exists,
    #[error("unknown region")]
    UnknownRegion,
    #[error("no region is registered")]
    NoRegion,
    #[error("unknown tenant")]
    UnknownTenant,
    #[error("store: {0}")]
    Store(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub rcp: String,
    pub eki: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionView {
    pub id: String,
    pub rcp: String,
    pub eki: String,
    pub tenants: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TenantView {
    pub name: String,
    pub region: String,
    pub rcp: String,
    pub eki: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pre {
    pub pre_id: String,
    pub tenant: String,
    pub label: String,
    pub group: String,
    pub region: String,
    pub cell: Option<String>,
    pub created_at_s: u64,
    pub expires_at_s: u64,
    #[serde(default)]
    pub queued: bool,
    #[serde(default)]
    pub ttl_s: u64,
    #[serde(default)]
    pub waiting_token: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    regions: BTreeMap<String, Region>,
    tenants: BTreeMap<String, String>,
    #[serde(default)]
    pre: BTreeMap<String, Pre>,
    #[serde(default)]
    next_pre: u64,
}

pub struct Registry {
    file: Option<PathBuf>,
    state: Mutex<State>,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn addr_ok(s: &str) -> bool {
    s.parse::<SocketAddr>().is_ok()
}

impl State {
    fn load(&self, tenant: &str, region: &str) -> Option<TenantView> {
        let r = self.regions.get(region)?;
        Some(TenantView {
            name: tenant.into(),
            region: region.into(),
            rcp: r.rcp.clone(),
            eki: r.eki.clone(),
        })
    }

    fn count(&self, region: &str) -> usize {
        self.tenants.values().filter(|r| *r == region).count()
    }

    fn lightest(&self) -> Option<String> {
        self.regions
            .keys()
            .min_by_key(|id| (self.count(id), (*id).clone()))
            .cloned()
    }
}

impl Registry {
    pub fn open(file: Option<PathBuf>) -> Result<Self, RegistryError> {
        let state = match file.as_ref().filter(|f| f.exists()) {
            Some(f) => {
                let text =
                    std::fs::read_to_string(f).map_err(|e| RegistryError::Store(e.to_string()))?;
                serde_json::from_str(&text).map_err(|e| RegistryError::Store(e.to_string()))?
            }
            None => State::default(),
        };
        Ok(Self {
            file,
            state: Mutex::new(state),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn commit(&self, guard: &mut State, next: State) -> Result<(), RegistryError> {
        if let Some(f) = &self.file {
            let tmp = f.with_extension("tmp");
            let text = serde_json::to_string_pretty(&next)
                .map_err(|e| RegistryError::Store(e.to_string()))?;
            std::fs::write(&tmp, text).map_err(|e| RegistryError::Store(e.to_string()))?;
            std::fs::rename(&tmp, f).map_err(|e| RegistryError::Store(e.to_string()))?;
        }
        *guard = next;
        Ok(())
    }

    pub fn set_region(&self, id: &str, rcp: &str, eki: &str) -> Result<(), RegistryError> {
        if !name_ok(id) {
            return Err(RegistryError::BadName);
        }
        if !addr_ok(rcp) || !addr_ok(eki) {
            return Err(RegistryError::BadAddress);
        }
        let mut guard = self.lock();
        let mut next = guard.clone();
        let region = Region {
            rcp: rcp.into(),
            eki: eki.into(),
        };
        next.regions.insert(id.into(), region);
        self.commit(&mut guard, next)
    }

    pub fn regions(&self) -> Vec<RegionView> {
        let s = self.lock();
        s.regions
            .iter()
            .map(|(id, r)| RegionView {
                id: id.clone(),
                rcp: r.rcp.clone(),
                eki: r.eki.clone(),
                tenants: s.count(id),
            })
            .collect()
    }

    pub fn add_tenant(
        &self,
        name: &str,
        region: Option<&str>,
    ) -> Result<TenantView, RegistryError> {
        if !name_ok(name) {
            return Err(RegistryError::BadName);
        }
        let mut guard = self.lock();
        if guard.tenants.contains_key(name) {
            return Err(RegistryError::Exists);
        }
        let home = match region {
            Some(r) if guard.regions.contains_key(r) => r.to_string(),
            Some(_) => return Err(RegistryError::UnknownRegion),
            None => guard.lightest().ok_or(RegistryError::NoRegion)?,
        };
        let mut next = guard.clone();
        next.tenants.insert(name.into(), home.clone());
        let view = next.load(name, &home).ok_or(RegistryError::UnknownRegion)?;
        self.commit(&mut guard, next)?;
        Ok(view)
    }

    pub fn remove_tenant(&self, name: &str) -> Result<bool, RegistryError> {
        let mut guard = self.lock();
        if !guard.tenants.contains_key(name) {
            return Ok(false);
        }
        let mut next = guard.clone();
        next.tenants.remove(name);
        next.pre.retain(|_, p| p.tenant != name);
        self.commit(&mut guard, next)?;
        Ok(true)
    }

    pub fn next_pre(&self, tenant: &str) -> Result<(String, TenantView), RegistryError> {
        let mut guard = self.lock();
        let region = guard
            .tenants
            .get(tenant)
            .cloned()
            .ok_or(RegistryError::UnknownTenant)?;
        let view = guard
            .load(tenant, &region)
            .ok_or(RegistryError::UnknownRegion)?;
        let mut next = guard.clone();
        next.next_pre += 1;
        let id = format!("{PRE_PREFIX}{:0PRE_DIGITS$}", next.next_pre);
        self.commit(&mut guard, next)?;
        Ok((id, view))
    }

    pub fn record_pre(&self, pre: Pre) -> Result<(), RegistryError> {
        let mut guard = self.lock();
        let mut next = guard.clone();
        next.pre.insert(pre.pre_id.clone(), pre);
        self.commit(&mut guard, next)
    }

    pub fn queued(&self) -> Vec<Pre> {
        self.lock()
            .pre
            .values()
            .filter(|p| p.queued)
            .cloned()
            .collect()
    }

    pub fn waiting(&self, id: &str) -> Option<String> {
        self.lock()
            .pre
            .get(id)
            .and_then(|p| p.waiting_token.clone())
    }

    pub fn forget(&self, id: &str) -> Result<(), RegistryError> {
        let mut guard = self.lock();
        if !guard.pre.get(id).is_some_and(|p| p.waiting_token.is_some()) {
            return Ok(());
        }
        let mut next = guard.clone();
        if let Some(p) = next.pre.get_mut(id) {
            p.waiting_token = None;
        }
        self.commit(&mut guard, next)
    }

    pub fn pre(&self, id: &str) -> Option<Pre> {
        self.lock().pre.get(id).cloned()
    }

    pub fn pres(&self, tenant: Option<&str>) -> Vec<Pre> {
        self.lock()
            .pre
            .values()
            .filter(|p| tenant.is_none_or(|t| p.tenant == t))
            .cloned()
            .collect()
    }

    pub fn region_rcp(&self, region: &str) -> Option<String> {
        self.lock().regions.get(region).map(|r| r.rcp.clone())
    }

    pub fn tenant(&self, name: &str) -> Option<TenantView> {
        let s = self.lock();
        let region = s.tenants.get(name)?;
        s.load(name, region)
    }

    pub fn tenants(&self) -> Vec<TenantView> {
        let s = self.lock();
        s.tenants.iter().filter_map(|(t, r)| s.load(t, r)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RCP_A: &str = "127.0.0.1:19104";
    const EKI_A: &str = "127.0.0.1:19105";
    const RCP_B: &str = "127.0.0.1:19204";
    const EKI_B: &str = "127.0.0.1:19205";

    fn two() -> Registry {
        let r = Registry::open(None).unwrap();
        r.set_region("region-a", RCP_A, EKI_A).unwrap();
        r.set_region("region-b", RCP_B, EKI_B).unwrap();
        r
    }

    #[test]
    fn explicit() {
        let t = two().add_tenant("veltris", Some("region-b")).unwrap();
        assert_eq!((t.region.as_str(), t.rcp.as_str()), ("region-b", RCP_B));
        assert_eq!(t.eki, EKI_B);
    }

    #[test]
    fn spread() {
        let r = two();
        let homes: Vec<String> = ["t1", "t2", "t3", "t4"]
            .iter()
            .map(|n| r.add_tenant(n, None).unwrap().region)
            .collect();
        assert_eq!(homes, ["region-a", "region-b", "region-a", "region-b"]);
    }

    #[test]
    fn lighter_wins() {
        let r = two();
        r.add_tenant("t1", Some("region-a")).unwrap();
        r.add_tenant("t2", Some("region-a")).unwrap();
        assert_eq!(r.add_tenant("t3", None).unwrap().region, "region-b");
    }

    #[test]
    fn twice() {
        let r = two();
        r.add_tenant("t1", None).unwrap();
        assert_eq!(
            r.add_tenant("t1", Some("region-b")),
            Err(RegistryError::Exists)
        );
        assert_eq!(r.tenant("t1").unwrap().region, "region-a");
    }

    #[test]
    fn unknown_region() {
        assert_eq!(
            two().add_tenant("t1", Some("region-z")),
            Err(RegistryError::UnknownRegion)
        );
    }

    #[test]
    fn no_region() {
        let r = Registry::open(None).unwrap();
        assert_eq!(r.add_tenant("t1", None), Err(RegistryError::NoRegion));
    }

    #[test]
    fn names() {
        let r = two();
        for bad in [
            "",
            "Upper",
            "has space",
            "under_score",
            &"x".repeat(MAX_NAME + 1),
        ] {
            assert_eq!(
                r.add_tenant(bad, None),
                Err(RegistryError::BadName),
                "{bad}"
            );
        }
        assert_eq!(
            r.set_region("Bad", RCP_A, EKI_A),
            Err(RegistryError::BadName)
        );
    }

    #[test]
    fn addresses() {
        let r = Registry::open(None).unwrap();
        assert_eq!(
            r.set_region("a", "nope", EKI_A),
            Err(RegistryError::BadAddress)
        );
        assert_eq!(
            r.set_region("a", RCP_A, "1.2.3.4"),
            Err(RegistryError::BadAddress)
        );
    }

    #[test]
    fn counted() {
        let r = two();
        r.add_tenant("t1", Some("region-a")).unwrap();
        r.add_tenant("t2", Some("region-a")).unwrap();
        let counts: Vec<usize> = r.regions().iter().map(|v| v.tenants).collect();
        assert_eq!(counts, [2, 0]);
    }

    #[test]
    fn region_moves_address() {
        let r = two();
        r.add_tenant("t1", Some("region-a")).unwrap();
        r.set_region("region-a", RCP_B, EKI_B).unwrap();
        assert_eq!(r.tenant("t1").unwrap().rcp, RCP_B);
    }

    #[test]
    fn kept() {
        let dir = std::env::temp_dir().join(format!("gcp-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("state.json");
        {
            let r = Registry::open(Some(file.clone())).unwrap();
            r.set_region("region-a", RCP_A, EKI_A).unwrap();
            r.add_tenant("t1", None).unwrap();
        }
        let r = Registry::open(Some(file)).unwrap();
        assert_eq!(r.tenant("t1").unwrap().region, "region-a");
        assert_eq!(r.regions().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kept_until_forgotten() {
        let r = two();
        r.add_tenant("t1", None).unwrap();
        let (id, home) = r.next_pre("t1").unwrap();
        r.record_pre(Pre {
            pre_id: id.clone(),
            tenant: "t1".into(),
            label: String::new(),
            group: "g".into(),
            region: home.region,
            cell: None,
            created_at_s: 1,
            expires_at_s: 2,
            queued: false,
            ttl_s: 5,
            waiting_token: Some("tok".into()),
        })
        .unwrap();
        assert_eq!(r.waiting(&id), Some("tok".to_string()));
        assert_eq!(r.waiting(&id), Some("tok".to_string()));
        r.forget(&id).unwrap();
        assert_eq!(r.waiting(&id), None);
        assert_eq!(r.waiting("nope"), None);
    }

    #[test]
    fn pre_goes_with_tenant() {
        let r = two();
        r.add_tenant("t1", None).unwrap();
        let (id, home) = r.next_pre("t1").unwrap();
        r.record_pre(Pre {
            pre_id: id.clone(),
            tenant: "t1".into(),
            label: String::new(),
            group: "g".into(),
            region: home.region,
            cell: None,
            created_at_s: 1,
            expires_at_s: 2,
            queued: false,
            ttl_s: 0,
            waiting_token: None,
        })
        .unwrap();
        assert_eq!(r.pres(Some("t1")).len(), 1);
        assert!(r.remove_tenant("t1").unwrap());
        assert!(r.pre(&id).is_none());
        assert!(matches!(
            r.next_pre("t1"),
            Err(RegistryError::UnknownTenant)
        ));
    }

    #[test]
    fn unwritable() {
        let r = Registry::open(Some("/nonexistent-dir/state.json".into())).unwrap();
        assert!(matches!(
            r.set_region("a", RCP_A, EKI_A),
            Err(RegistryError::Store(_))
        ));
        assert!(r.regions().is_empty());
    }
}
