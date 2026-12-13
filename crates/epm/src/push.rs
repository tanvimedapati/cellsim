use common::metrics::Meter;
use proto::ep::EpPush;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

struct Entry {
    tenant: String,
    push: mpsc::Sender<EpPush>,
    token: u64,
}

#[derive(Clone, Default)]
pub struct Registry {
    sessions: Arc<Mutex<HashMap<String, Entry>>>,
    next: Arc<AtomicU64>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Fanned {
    pub sent: usize,
    pub dropped: usize,
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn attach(&self, ep: &str, tenant: &str, push: mpsc::Sender<EpPush>) -> u64 {
        let token = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = Entry {
            tenant: tenant.into(),
            push,
            token,
        };
        self.lock().insert(ep.into(), entry);
        token
    }

    pub fn detach(&self, ep: &str, token: u64) {
        let mut all = self.lock();
        if all.get(ep).is_some_and(|e| e.token == token) {
            all.remove(ep);
        }
    }

    pub fn count(&self) -> usize {
        self.lock().len()
    }

    pub fn holds(&self, ep: &str) -> bool {
        self.lock().contains_key(ep)
    }

    pub fn push_tenant(&self, tenant: &str, push: &EpPush) -> Fanned {
        let targets: Vec<mpsc::Sender<EpPush>> = self
            .lock()
            .values()
            .filter(|e| e.tenant == tenant)
            .map(|e| e.push.clone())
            .collect();
        let mut out = Fanned::default();
        for t in targets {
            match t.try_send(push.clone()) {
                Ok(()) => out.sent += 1,
                Err(_) => out.dropped += 1,
            }
        }
        out
    }

    pub fn push_ep(&self, ep: &str, push: EpPush) -> bool {
        let target = self.lock().get(ep).map(|e| e.push.clone());
        target.is_some_and(|t| t.try_send(push).is_ok())
    }
}

#[derive(Default)]
pub struct Acks {
    started: Mutex<HashMap<(String, u64), Instant>>,
}

impl Acks {
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, u64), Instant>> {
        self.started.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn started(&self, tenant: &str, ver: u64) {
        self.lock().insert((tenant.into(), ver), Instant::now());
    }

    pub fn took(&self, tenant: &str, ver: u64) -> Option<Duration> {
        self.lock()
            .get(&(tenant.to_string(), ver))
            .map(Instant::elapsed)
    }

    pub fn record(&self, meter: &Meter, tenant: &str, ver: u64) -> Option<Duration> {
        let took = self.took(tenant, ver)?;
        meter.policy_ack(took);
        Some(took)
    }
}

pub fn fanout_policy(registry: &Registry, acks: &Acks, tenant: &str, ver: u64) -> Fanned {
    acks.started(tenant, ver);
    registry.push_tenant(tenant, &EpPush::PolicyUpdate { ver })
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUEUE: usize = 4;

    fn session(r: &Registry, ep: &str, tenant: &str) -> (u64, mpsc::Receiver<EpPush>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        (r.attach(ep, tenant, tx), rx)
    }

    #[test]
    fn tenant_only() {
        let r = Registry::default();
        let (_a, mut a) = session(&r, "ep-1", "T1");
        let (_b, mut b) = session(&r, "ep-2", "T2");
        let (_c, mut c) = session(&r, "ep-3", "T1");
        let out = r.push_tenant("T1", &EpPush::PolicyUpdate { ver: 3 });
        assert_eq!(
            out,
            Fanned {
                sent: 2,
                dropped: 0
            }
        );
        assert_eq!(a.try_recv().unwrap(), EpPush::PolicyUpdate { ver: 3 });
        assert_eq!(c.try_recv().unwrap(), EpPush::PolicyUpdate { ver: 3 });
        assert!(b.try_recv().is_err());
    }

    #[test]
    fn one() {
        let r = Registry::default();
        let (_a, mut a) = session(&r, "ep-1", "T1");
        let (_b, mut b) = session(&r, "ep-2", "T1");
        let why = EpPush::Suspend { reason: "x".into() };
        assert!(r.push_ep("ep-1", why.clone()));
        assert!(!r.push_ep("ep-9", why.clone()));
        assert_eq!(a.try_recv().unwrap(), why);
        assert!(b.try_recv().is_err());
    }

    #[test]
    fn replaced() {
        let r = Registry::default();
        let (old, _x) = session(&r, "ep-1", "T1");
        let (_new, mut y) = session(&r, "ep-1", "T1");
        r.detach("ep-1", old);
        assert!(r.holds("ep-1"));
        assert_eq!(r.count(), 1);
        r.push_ep("ep-1", EpPush::Reauth { reason: "r".into() });
        assert!(y.try_recv().is_ok());
    }

    #[test]
    fn gone() {
        let r = Registry::default();
        let (t, _rx) = session(&r, "ep-1", "T1");
        r.detach("ep-1", t);
        assert_eq!(r.count(), 0);
        assert_eq!(
            r.push_tenant("T1", &EpPush::PolicyUpdate { ver: 1 }).sent,
            0
        );
    }

    #[test]
    fn full() {
        let r = Registry::default();
        let (_t, _rx) = session(&r, "ep-1", "T1");
        let mut last = Fanned::default();
        for v in 0..=QUEUE as u64 {
            last = r.push_tenant("T1", &EpPush::PolicyUpdate { ver: v });
        }
        assert_eq!(
            last,
            Fanned {
                sent: 0,
                dropped: 1
            }
        );
    }

    #[test]
    fn timed() {
        let acks = Acks::default();
        assert!(acks.took("T1", 2).is_none());
        let r = Registry::default();
        fanout_policy(&r, &acks, "T1", 2);
        assert!(acks.took("T1", 2).is_some());
        assert!(acks.took("T1", 3).is_none());
        assert!(acks.took("T2", 2).is_none());
        assert!(acks.record(&Meter::new("test"), "T1", 2).is_some());
    }
}
