//registrar
//author : tanvi medapati
use crate::ca::{CaError, TestCa};
use crate::control::{Control, ControlError};
use crate::tokens::{Entry, Standing, TokenStore};
use proto::admin::EndpointStatus;
use proto::ep::RegisterReply;
use proto::error::ErrorCode;
use proto::regional::{
    CellInfo, CertReply, CertReq, ControlKind, CredentialReply, CredentialReq, EnrolmentState,
    EnrolmentView, RegisterReq,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

pub const REGISTRY_FILE: &str = "registry.json";
const ID_DIGITS: usize = 4;
const TMP_SUFFIX: &str = "tmp";

#[derive(Debug, thiserror::Error)]
pub enum RegError {
    #[error("token: {0:?}")]
    Token(ErrorCode),
    #[error(transparent)]
    Ca(#[from] CaError),
    #[error(transparent)]
    Cell(#[from] ControlError),
    #[error("unknown endpoint")]
    Unknown,
    #[error("suspended")]
    Suspended,
    #[error("cell is not registered for this tenant")]
    UnknownCell,
    #[error("that label already has a credential")]
    LabelInUse,
    #[error("the cell is not answering")]
    CellDown,
}

impl RegError {
    pub fn code(&self) -> ErrorCode {
        match self {
            RegError::Token(c) => *c,
            RegError::Unknown => ErrorCode::UnknownEndpoint,
            RegError::Suspended => ErrorCode::Suspended,
            RegError::UnknownCell => ErrorCode::UnknownCell,
            RegError::LabelInUse => ErrorCode::LabelInUse,
            RegError::Ca(CaError::Cert(_)) => ErrorCode::CsrMismatch,
            RegError::Ca(_) | RegError::Cell(_) | RegError::CellDown => {
                ErrorCode::UpstreamUnavailable
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub tenant: String,
    pub group: String,
    pub cell: String,
    pub serial: String,
    pub status: EndpointStatus,
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    next: u64,
    tokens: Vec<(String, Entry)>,
    endpoints: Vec<(String, Endpoint)>,
}

pub struct Registrar<C> {
    file: Option<PathBuf>,
    tokens: TokenStore,
    ca: TestCa,
    control: C,
    policy_ver: u64,
    next: AtomicU64,
    endpoints: Mutex<HashMap<String, Endpoint>>,
}

impl<C: Control> Registrar<C> {
    pub fn new(ca: TestCa, control: C, policy_ver: u64) -> Self {
        Self {
            file: None,
            tokens: TokenStore::new(),
            ca,
            control,
            policy_ver,
            next: AtomicU64::new(1),
            endpoints: Mutex::new(HashMap::new()),
        }
    }

    pub fn keep_in(mut self, dir: &Path) -> Result<Self, ControlError> {
        let file = dir.join(REGISTRY_FILE);
        if file.exists() {
            let raw =
                std::fs::read_to_string(&file).map_err(|e| ControlError::Store(e.to_string()))?;
            let saved: Saved =
                serde_json::from_str(&raw).map_err(|e| ControlError::Store(e.to_string()))?;
            self.next.store(saved.next.max(1), Ordering::Relaxed);
            self.tokens.restore(saved.tokens);
            self.lock().extend(saved.endpoints);
        }
        self.file = Some(file);
        Ok(self)
    }

    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let saved = Saved {
            next: self.next.load(Ordering::Relaxed),
            tokens: self.tokens.rows(),
            endpoints: self
                .lock()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        };
        let tmp = file.with_extension(TMP_SUFFIX);
        let wrote = serde_json::to_vec(&saved)
            .map_err(|e| e.to_string())
            .and_then(|b| std::fs::write(&tmp, b).map_err(|e| e.to_string()))
            .and_then(|()| std::fs::rename(&tmp, file).map_err(|e| e.to_string()));
        if let Err(e) = wrote {
            eprintln!("rcp registry not saved: {e}");
        }
    }

    pub fn join(&self, info: &CellInfo) -> Result<(), ControlError> {
        self.control.join(info)
    }

    pub fn silent(&self) -> Vec<String> {
        self.control.silent()
    }

    pub fn cells(&self) -> Vec<CellInfo> {
        self.control.cells()
    }

    pub fn known(&self, tenant: &str) -> bool {
        self.control.known(tenant)
    }

    pub fn assign(&self, tenant: &str, cell: &str) -> Result<(), ControlError> {
        self.control.assign(tenant, cell)
    }

    pub fn unassign(&self, tenant: &str) -> Result<bool, ControlError> {
        self.control.unassign(tenant)
    }

    pub fn assigned(&self) -> Vec<(String, String)> {
        self.control.assigned()
    }

    pub fn credential(&self, req: &CredentialReq, now_s: u64) -> Result<CredentialReply, RegError> {
        let token = self
            .tokens
            .make_labelled(&req.tenant, &req.group, &req.label, req.ttl_s, now_s)
            .map_err(|e| RegError::Ca(CaError::Random(e)))?
            .ok_or(RegError::LabelInUse)?;
        let cell = self
            .control
            .assigned()
            .into_iter()
            .find(|(t, _)| *t == req.tenant)
            .map(|(_, c)| c);
        self.save();
        Ok(CredentialReply {
            token,
            expires_at_s: now_s + req.ttl_s,
            cell,
        })
    }

    pub fn enrolment(&self, label: &str, now_s: u64) -> Option<EnrolmentView> {
        if let Some((ep_id, ep)) = self
            .lock()
            .iter()
            .find(|(_, e)| e.label.as_deref() == Some(label))
        {
            return Some(EnrolmentView {
                label: label.to_string(),
                state: EnrolmentState::Enrolled,
                tenant: ep.tenant.clone(),
                group: ep.group.clone(),
                expires_at_s: None,
                ep_id: Some(ep_id.clone()),
                cell: Some(ep.cell.clone()),
                serial: Some(ep.serial.clone()),
            });
        }
        let seen = self.tokens.by_label(label, now_s)?;
        let state = match seen.standing {
            Standing::Pending => EnrolmentState::Pending,
            Standing::Used => EnrolmentState::Enrolled,
            Standing::Expired => EnrolmentState::Expired,
        };
        Some(EnrolmentView {
            label: label.to_string(),
            state,
            tenant: seen.enrol.tenant,
            group: seen.enrol.group,
            expires_at_s: Some(seen.expires_at_s),
            ep_id: None,
            cell: None,
            serial: None,
        })
    }

    pub fn tokens(&self) -> &TokenStore {
        &self.tokens
    }

    pub fn endpoint(&self, ep_id: &str) -> Option<Endpoint> {
        self.lock().get(ep_id).cloned()
    }

    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Endpoint>> {
        self.endpoints.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn next_id(&self) -> String {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        format!("ep-{n:0ID_DIGITS$}")
    }

    pub fn set_status(&self, ep_id: &str, status: EndpointStatus) -> Result<Endpoint, RegError> {
        let ep = {
            let mut all = self.lock();
            let ep = all.get_mut(ep_id).ok_or(RegError::Unknown)?;
            ep.status = status;
            ep.clone()
        };
        self.save();
        let kind = match status {
            EndpointStatus::Suspended => ControlKind::Suspend,
            EndpointStatus::Active => ControlKind::Resume,
        };
        self.control
            .send(kind, &ep.tenant, Some(&ep.cell), Some(ep_id), None)?;
        Ok(ep)
    }

    pub fn keys(&self, ep_id: &str, kind: ControlKind) -> Result<Endpoint, RegError> {
        let ep = self.lock().get(ep_id).cloned().ok_or(RegError::Unknown)?;
        self.control
            .send(kind, &ep.tenant, Some(&ep.cell), Some(ep_id), None)?;
        Ok(ep)
    }

    pub fn policy_changed(&self, tenant: &str, ver: u64) -> Result<(), RegError> {
        Ok(self
            .control
            .send(ControlKind::PolicyChanged, tenant, None, None, Some(ver))?)
    }

    pub fn renew(&self, req: &CertReq, now_s: u64) -> Result<CertReply, RegError> {
        let mut all = self.lock();
        let ep = all.get_mut(&req.ep_id).ok_or(RegError::Unknown)?;
        if ep.status != EndpointStatus::Active {
            return Err(RegError::Suspended);
        }
        let issued = self.ca.issue(&req.csr, &req.ep_id, now_s)?;
        ep.serial = issued.serial.clone();
        Ok(CertReply {
            cert: issued.cert_pem,
            not_after: issued.not_after,
            serial: issued.serial,
        })
    }

    pub fn register(&self, req: &RegisterReq, now_s: u64) -> Result<RegisterReply, RegError> {
        let who = self
            .tokens
            .peek(&req.token, now_s)
            .map_err(RegError::Token)?;
        if !self.control.serves(&who.tenant, &req.cell) {
            return Err(RegError::UnknownCell);
        }
        if self.control.silent().contains(&req.cell) {
            return Err(RegError::CellDown);
        }
        let ep_id = self.next_id();
        let issued = self.ca.issue(&req.csr, &ep_id, now_s)?;
        let enrol = self
            .tokens
            .take(&req.token, now_s)
            .map_err(RegError::Token)?;
        self.lock().insert(
            ep_id.clone(),
            Endpoint {
                tenant: enrol.tenant.clone(),
                group: enrol.group,
                cell: req.cell.clone(),
                serial: issued.serial,
                status: EndpointStatus::Active,
                label: enrol.label,
            },
        );
        let sent = self.control.send(
            ControlKind::EndpointAdded,
            &enrol.tenant,
            Some(&req.cell),
            Some(&ep_id),
            None,
        );
        if let Err(e) = sent {
            self.lock().remove(&ep_id);
            self.save();
            return Err(e.into());
        }
        self.save();
        Ok(RegisterReply {
            ep_id,
            tenant: enrol.tenant,
            client_cert: issued.cert_pem,
            ca_chain: self.ca.ca_pem(),
            cells: vec![req.cell.clone()],
            policy_ver: self.policy_ver,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::ep::Device;
    use rcgen::{CertificateParams, KeyPair};
    use std::sync::Arc;
    use std::thread;

    const NOW: u64 = 1_800_000_000;
    const TTL: u64 = 60;
    const LIFE: u64 = 3600;
    const POLICY_VER: u64 = 7;
    const CELL: &str = "cell-1";
    const THREADS: usize = 8;

    type Log = Arc<Mutex<Vec<(ControlKind, String, Option<String>)>>>;

    #[derive(Clone, Default)]
    struct Rec {
        log: Log,
        down: bool,
        quiet: bool,
    }

    impl Control for Rec {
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
            let row = (kind, tenant.to_string(), ep_id.map(str::to_string));
            self.log.lock().unwrap().push(row);
            Ok(())
        }

        fn silent(&self) -> Vec<String> {
            if self.quiet {
                vec![CELL.to_string()]
            } else {
                Vec::new()
            }
        }
    }

    fn reg(rec: Rec) -> Registrar<Rec> {
        Registrar::new(TestCa::new("test ca", LIFE).unwrap(), rec, POLICY_VER)
    }

    fn csr() -> String {
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.serialize_request(&key).unwrap().pem().unwrap()
    }

    fn req(token: &str, csr: &str) -> RegisterReq {
        RegisterReq {
            cell: CELL.into(),
            token: token.into(),
            csr: csr.into(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        }
    }

    fn token(r: &Registrar<Rec>) -> String {
        r.tokens()
            .make("T1", "finance", 1, TTL, NOW)
            .unwrap()
            .remove(0)
    }

    fn kept(dir: &Path) -> Registrar<Rec> {
        reg(Rec::default()).keep_in(dir).unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rcp-keep-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let _ = std::fs::remove_file(d.join(REGISTRY_FILE));
        d
    }

    #[test]
    fn survives_restart() {
        let dir = scratch("a");
        let first = kept(&dir);
        let want = CredentialReq {
            tenant: "T1".into(),
            group: "g".into(),
            ttl_s: TTL,
            label: "pre-0001".into(),
        };
        let t = first.credential(&want, NOW).unwrap().token;
        let again = kept(&dir);
        let seen = again.enrolment("pre-0001", NOW).unwrap();
        assert_eq!(seen.state, EnrolmentState::Pending);
        let out = again.register(&req(&t, &csr()), NOW).unwrap();
        assert_eq!(out.ep_id, "ep-0001");
        let third = kept(&dir);
        let seen = third.enrolment("pre-0001", NOW).unwrap();
        assert_eq!(seen.state, EnrolmentState::Enrolled);
        assert_eq!(seen.ep_id.as_deref(), Some("ep-0001"));
        let t2 = third
            .tokens()
            .make("T1", "g", 1, TTL, NOW)
            .unwrap()
            .remove(0);
        assert_eq!(
            third.register(&req(&t2, &csr()), NOW).unwrap().ep_id,
            "ep-0002"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cell_silent() {
        let r = reg(Rec {
            quiet: true,
            ..Rec::default()
        });
        let t = token(&r);
        let got = r.register(&req(&t, &csr()), NOW);
        assert!(matches!(got, Err(RegError::CellDown)));
        assert_eq!(r.count(), 0);
        assert!(r.tokens().peek(&t, NOW).is_ok());
    }

    #[test]
    fn ok() {
        let r = reg(Rec::default());
        let t = token(&r);
        let out = r.register(&req(&t, &csr()), NOW).unwrap();
        assert_eq!(out.ep_id, "ep-0001");
        assert_eq!(out.tenant, "T1");
        assert_eq!(out.cells, vec![CELL.to_string()]);
        assert_eq!(out.policy_ver, POLICY_VER);
        assert!(out.client_cert.contains("BEGIN CERTIFICATE"));
        assert_eq!(out.ca_chain, r.ca.ca_pem());
    }

    #[test]
    fn sent() {
        let rec = Rec::default();
        let r = reg(rec.clone());
        let t = token(&r);
        r.register(&req(&t, &csr()), NOW).unwrap();
        let log = rec.log.lock().unwrap();
        let want = (
            ControlKind::EndpointAdded,
            "T1".to_string(),
            Some("ep-0001".to_string()),
        );
        assert_eq!(*log, vec![want]);
    }

    #[test]
    fn stored() {
        let r = reg(Rec::default());
        let t = token(&r);
        r.register(&req(&t, &csr()), NOW).unwrap();
        let e = r.endpoint("ep-0001").unwrap();
        assert_eq!((e.tenant.as_str(), e.group.as_str()), ("T1", "finance"));
        assert_eq!(e.cell, CELL);
    }

    #[test]
    fn ids() {
        let r = reg(Rec::default());
        let ts = r.tokens().make("T1", "finance", 2, TTL, NOW).unwrap();
        let a = r.register(&req(&ts[0], &csr()), NOW).unwrap();
        let b = r.register(&req(&ts[1], &csr()), NOW).unwrap();
        assert_eq!((a.ep_id.as_str(), b.ep_id.as_str()), ("ep-0001", "ep-0002"));
    }

    #[test]
    fn twice() {
        let rec = Rec::default();
        let r = reg(rec.clone());
        let t = token(&r);
        r.register(&req(&t, &csr()), NOW).unwrap();
        let e = r.register(&req(&t, &csr()), NOW).unwrap_err();
        assert_eq!(e.code(), ErrorCode::TokenUsed);
        assert_eq!(rec.log.lock().unwrap().len(), 1);
        assert_eq!(r.count(), 1);
    }

    #[test]
    fn unknown() {
        let rec = Rec::default();
        let r = reg(rec.clone());
        let e = r.register(&req("nope", &csr()), NOW).unwrap_err();
        assert_eq!(e.code(), ErrorCode::TokenInvalid);
        assert!(rec.log.lock().unwrap().is_empty());
    }

    #[test]
    fn expired() {
        let r = reg(Rec::default());
        let t = token(&r);
        let e = r.register(&req(&t, &csr()), NOW + TTL).unwrap_err();
        assert_eq!(e.code(), ErrorCode::TokenExpired);
    }

    #[test]
    fn junk() {
        let rec = Rec::default();
        let r = reg(rec.clone());
        let t = token(&r);
        let e = r.register(&req(&t, "not a csr"), NOW).unwrap_err();
        assert_eq!(e.code(), ErrorCode::CsrMismatch);
        assert!(r.register(&req(&t, &csr()), NOW).is_ok());
    }

    #[test]
    fn down() {
        let rec = Rec {
            down: true,
            ..Rec::default()
        };
        let r = reg(rec);
        let t = token(&r);
        let e = r.register(&req(&t, &csr()), NOW).unwrap_err();
        assert_eq!(e.code(), ErrorCode::UpstreamUnavailable);
        assert_eq!(r.count(), 0);
    }

    #[test]
    fn race() {
        let rec = Rec::default();
        let r = Arc::new(reg(rec.clone()));
        let t = token(&r);
        let c = csr();
        let hands: Vec<_> = (0..THREADS)
            .map(|_| {
                let (r, q) = (r.clone(), req(&t, &c));
                thread::spawn(move || r.register(&q, NOW).is_ok())
            })
            .collect();
        let wins = hands
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
        assert_eq!(rec.log.lock().unwrap().len(), 1);
        assert_eq!(r.count(), 1);
    }

    fn enrolled(r: &Registrar<Rec>) -> String {
        let t = token(r);
        r.register(&req(&t, &csr()), NOW).unwrap().ep_id
    }

    fn renewal(ep: &str) -> CertReq {
        CertReq {
            ep_id: ep.into(),
            csr: csr(),
        }
    }

    #[test]
    fn renewed() {
        let r = reg(Rec::default());
        let ep = enrolled(&r);
        let before = r.endpoint(&ep).unwrap().serial;
        let out = r.renew(&renewal(&ep), NOW + LIFE / 2).unwrap();
        assert!(out.cert.contains("BEGIN CERTIFICATE"));
        assert_ne!(out.serial, before);
        assert_eq!(r.endpoint(&ep).unwrap().serial, out.serial);
    }

    #[test]
    fn renew_paused() {
        let r = reg(Rec::default());
        let ep = enrolled(&r);
        r.set_status(&ep, EndpointStatus::Suspended).unwrap();
        let out = r.renew(&renewal(&ep), NOW);
        assert!(matches!(out, Err(RegError::Suspended)));
    }

    #[test]
    fn renew_unknown() {
        let r = reg(Rec::default());
        let out = r.renew(&renewal("ep-9999"), NOW);
        assert!(matches!(out, Err(RegError::Unknown)));
    }
}
