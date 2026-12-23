use crate::session::{Handler, MODULE};
use common::config::Admit as Rules;
use common::ids::EpId;
use common::metrics::{Dir, Meter, OK, REFUSED};
use proto::ep::{EpReply, EpRequest};
use proto::error::{ErrorCode, ErrorReply};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

const KIND: &str = "admit";
const WAIT_KIND: &str = "admit.wait";
const QUEUED: &str = "queued";
const BUSY_WHY: &str = "cell is busy, retry later";
const RANDOM_BYTES: usize = 8;

type Open = Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>;

pub struct Admit<H> {
    inner: H,
    rules: Rules,
    slots: Arc<Semaphore>,
    waiting: AtomicUsize,
    open: Open,
    hold: Duration,
}

pub fn pick(min_s: u64, max_s: u64, random: u64) -> u64 {
    let spread = max_s.saturating_sub(min_s);
    min_s + random % (spread + 1)
}

fn locked(open: &Open) -> MutexGuard<'_, HashMap<String, oneshot::Sender<()>>> {
    open.lock().unwrap_or_else(|e| e.into_inner())
}

impl<H: Handler + Send + Sync> Admit<H> {
    pub fn new(inner: H, rules: Rules, hold: Duration) -> Self {
        Self {
            inner,
            slots: Arc::new(Semaphore::new(rules.workers)),
            rules,
            waiting: AtomicUsize::new(0),
            open: Open::default(),
            hold,
        }
    }

    fn gauge(&self) {
        let busy = self.rules.workers - self.slots.available_permits();
        Meter::new(MODULE).admission(self.waiting.load(Ordering::Acquire) as f64, busy as f64);
    }

    fn busy(&self) -> EpReply {
        let mut raw = [0u8; RANDOM_BYTES];
        let _ = getrandom::getrandom(&mut raw);
        let after = pick(
            self.rules.retry_min_s,
            self.rules.retry_max_s,
            u64::from_le_bytes(raw),
        );
        EpReply::Error(ErrorReply::new(ErrorCode::Overloaded, BUSY_WHY).retry_after(after))
    }

    async fn wait_for_slot(&self) -> Option<OwnedSemaphorePermit> {
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.rules.queue_len {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Meter::new(MODULE).request(KIND, Dir::In, QUEUED);
        self.gauge();
        let wait = Duration::from_millis(self.rules.max_wait_ms);
        let got = tokio::time::timeout(wait, self.slots.clone().acquire_owned()).await;
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        self.gauge();
        got.ok().and_then(Result::ok)
    }

    fn hold_slot(&self, ep: &EpId, permit: OwnedSemaphorePermit) {
        let (done, finished) = oneshot::channel();
        let key = ep.as_str().to_string();
        locked(&self.open).insert(key.clone(), done);
        let open = self.open.clone();
        let hold = self.hold;
        tokio::spawn(async move {
            if tokio::time::timeout(hold, finished).await.is_err() {
                locked(&open).remove(&key);
            }
            drop(permit);
        });
    }

    fn finish(&self, ep: &EpId) {
        if let Some(done) = locked(&self.open).remove(ep.as_str()) {
            let _ = done.send(());
        }
        self.gauge();
    }

    async fn start(&self, ep: &EpId) -> EpReply {
        if locked(&self.open).contains_key(ep.as_str()) {
            return self.inner.handle(ep, EpRequest::AuthStart).await;
        }
        let meter = Meter::new(MODULE);
        let began = Instant::now();
        let permit = match self.slots.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => match self.wait_for_slot().await {
                Some(p) => p,
                None => {
                    meter.request(KIND, Dir::Reply, REFUSED);
                    return self.busy();
                }
            },
        };
        meter.timed(WAIT_KIND, began.elapsed());
        meter.request(KIND, Dir::Reply, OK);
        let reply = self.inner.handle(ep, EpRequest::AuthStart).await;
        if matches!(reply, EpReply::Error(_)) {
            drop(permit);
        } else {
            self.hold_slot(ep, permit);
        }
        self.gauge();
        reply
    }
}

impl<H: Handler + Send + Sync> Handler for Admit<H> {
    async fn handle(&self, ep: &EpId, req: EpRequest) -> EpReply {
        if !self.rules.enabled {
            return self.inner.handle(ep, req).await;
        }
        if matches!(req, EpRequest::AuthStart) {
            return self.start(ep).await;
        }
        let answering = matches!(req, EpRequest::AuthAnswer { .. });
        let reply = self.inner.handle(ep, req).await;
        if answering {
            self.finish(ep);
        }
        reply
    }

    fn tenant_of(&self, ep: &EpId) -> impl std::future::Future<Output = Option<String>> + Send {
        self.inner.tenant_of(ep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DENIED: &str = "ep-denied";
    const HOLD: Duration = Duration::from_millis(150);
    const LONG: Duration = Duration::from_secs(30);
    const SETTLE: Duration = Duration::from_millis(60);
    const RETRY_MIN: u64 = 1;
    const RETRY_MAX: u64 = 5;

    struct Fake;

    impl Handler for Fake {
        async fn handle(&self, ep: &EpId, req: EpRequest) -> EpReply {
            match req {
                EpRequest::AuthStart if ep.as_str() == DENIED => {
                    EpReply::Error(ErrorReply::new(ErrorCode::Suspended, "no"))
                }
                EpRequest::AuthStart => EpReply::AuthChallenge {
                    nonce: "n".into(),
                    expires_in_s: 30,
                },
                EpRequest::AuthAnswer { .. } => EpReply::AuthResult {
                    ok: true,
                    keys_left: 1,
                    next_auth_s: 1,
                },
                _ => EpReply::StatusOk,
            }
        }
    }

    fn rules(workers: usize, queue_len: usize, max_wait_ms: u64) -> Rules {
        Rules {
            enabled: true,
            workers,
            queue_len,
            max_wait_ms,
            retry_min_s: RETRY_MIN,
            retry_max_s: RETRY_MAX,
        }
    }

    fn gate(
        workers: usize,
        queue_len: usize,
        max_wait_ms: u64,
        hold: Duration,
    ) -> Arc<Admit<Fake>> {
        Arc::new(Admit::new(
            Fake,
            rules(workers, queue_len, max_wait_ms),
            hold,
        ))
    }

    fn ep(n: &str) -> EpId {
        EpId::new(n)
    }

    fn answer() -> EpRequest {
        EpRequest::AuthAnswer {
            nonce: "n".into(),
            set_id: "s".into(),
            idx: 0,
            mac: "m".into(),
        }
    }

    fn admitted(r: &EpReply) -> bool {
        matches!(r, EpReply::AuthChallenge { .. })
    }

    fn refused_after(r: &EpReply) -> Option<u64> {
        match r {
            EpReply::Error(e) if e.code == ErrorCode::Overloaded => e.retry_after_s,
            _ => None,
        }
    }

    #[test]
    fn pick_in_range() {
        for r in 0..50 {
            let at = pick(RETRY_MIN, RETRY_MAX, r);
            assert!((RETRY_MIN..=RETRY_MAX).contains(&at));
        }
        assert_eq!(pick(3, 3, 99), 3);
    }

    #[tokio::test]
    async fn off_passes() {
        let mut r = rules(1, 0, 0);
        r.enabled = false;
        let g = Admit::new(Fake, r, LONG);
        for n in ["a", "b", "c"] {
            assert!(admitted(&g.handle(&ep(n), EpRequest::AuthStart).await));
        }
    }

    #[tokio::test]
    async fn full_refuses() {
        let g = gate(1, 0, 0, LONG);
        assert!(admitted(&g.handle(&ep("a"), EpRequest::AuthStart).await));
        let r = g.handle(&ep("b"), EpRequest::AuthStart).await;
        let after = refused_after(&r).unwrap();
        assert!((RETRY_MIN..=RETRY_MAX).contains(&after));
    }

    #[tokio::test]
    async fn answer_frees() {
        let g = gate(1, 0, 0, LONG);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        g.handle(&ep("a"), answer()).await;
        tokio::time::sleep(SETTLE).await;
        assert!(admitted(&g.handle(&ep("b"), EpRequest::AuthStart).await));
    }

    #[tokio::test]
    async fn expiry_frees() {
        let g = gate(1, 0, 0, HOLD);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        tokio::time::sleep(HOLD + SETTLE).await;
        assert!(admitted(&g.handle(&ep("b"), EpRequest::AuthStart).await));
    }

    #[tokio::test]
    async fn waiter_served() {
        let g = gate(1, 1, 2_000, LONG);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        let later = g.clone();
        let b = tokio::spawn(async move { later.handle(&ep("b"), EpRequest::AuthStart).await });
        tokio::time::sleep(SETTLE).await;
        g.handle(&ep("a"), answer()).await;
        assert!(admitted(&b.await.unwrap()));
    }

    #[tokio::test]
    async fn wait_runs_out() {
        let g = gate(1, 1, 50, LONG);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        let r = g.handle(&ep("b"), EpRequest::AuthStart).await;
        assert!(refused_after(&r).is_some());
    }

    #[tokio::test]
    async fn line_full() {
        let g = gate(1, 1, 2_000, LONG);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        let later = g.clone();
        let _b = tokio::spawn(async move { later.handle(&ep("b"), EpRequest::AuthStart).await });
        tokio::time::sleep(SETTLE).await;
        let began = Instant::now();
        let r = g.handle(&ep("c"), EpRequest::AuthStart).await;
        assert!(refused_after(&r).is_some());
        assert!(began.elapsed() < SETTLE);
    }

    #[tokio::test]
    async fn others_pass() {
        let g = gate(1, 0, 0, LONG);
        g.handle(&ep("a"), EpRequest::AuthStart).await;
        let r = g
            .handle(
                &ep("b"),
                EpRequest::Ping {
                    tunnels: 0,
                    policy_ver: 0,
                },
            )
            .await;
        assert!(matches!(r, EpReply::StatusOk));
        assert!(!matches!(
            g.handle(&ep("b"), answer()).await,
            EpReply::Error(_)
        ));
    }

    #[tokio::test]
    async fn denied_frees() {
        let g = gate(1, 0, 0, LONG);
        let r = g.handle(&ep(DENIED), EpRequest::AuthStart).await;
        assert!(refused_after(&r).is_none());
        assert!(admitted(&g.handle(&ep("a"), EpRequest::AuthStart).await));
    }

    #[tokio::test]
    async fn repeat_start_passes() {
        let g = gate(1, 0, 0, LONG);
        assert!(admitted(&g.handle(&ep("a"), EpRequest::AuthStart).await));
        assert!(admitted(&g.handle(&ep("a"), EpRequest::AuthStart).await));
    }
}
