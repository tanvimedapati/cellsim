use common::ids::EpId;
use common::metrics::{result_of, Dir, Meter};
use proto::envelope::Envelope;
use proto::ep::{EpPush, EpReply, EpRequest};
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub const MODULE: &str = "epm";
pub use proto::envelope::PUSH_ID_PREFIX;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn kind_name(req: &EpRequest) -> &'static str {
    match req {
        EpRequest::Hello { .. } => "hello",
        EpRequest::AuthStart => "auth.start",
        EpRequest::AuthAnswer { .. } => "auth.answer",
        EpRequest::KeysetGet { .. } => "keyset.get",
        EpRequest::Ping { .. } => "ping",
        EpRequest::PolicyGet { .. } => "policy.get",
        EpRequest::PolicyAck { .. } => "policy.ack",
        EpRequest::SuspendAck => "suspend.ack",
        EpRequest::CertRenew { .. } => "cert.renew",
        EpRequest::PeerLookup { .. } => "peer.lookup",
        EpRequest::Status { .. } => "status",
        EpRequest::Deregister { .. } => "deregister",
    }
}

pub trait Handler {
    fn handle(
        &self,
        ep: &EpId,
        req: EpRequest,
    ) -> impl std::future::Future<Output = EpReply> + Send;

    fn tenant_of(&self, _ep: &EpId) -> impl std::future::Future<Output = Option<String>> + Send {
        async { None }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    Reply(Envelope<EpReply>),
    Push(Envelope<EpPush>),
}

pub struct Session<H> {
    ep: EpId,
    handler: H,
    meter: Meter,
    pushes: mpsc::Receiver<EpPush>,
    push_seq: u64,
}

impl<H: Handler> Session<H> {
    pub fn new(ep: EpId, handler: H, pushes: mpsc::Receiver<EpPush>) -> Self {
        Self {
            ep,
            handler,
            meter: Meter::new(MODULE),
            pushes,
            push_seq: 0,
        }
    }

    async fn serve(&self, frame: &str) -> Option<Envelope<EpReply>> {
        match serde_json::from_str::<Envelope<EpRequest>>(frame) {
            Ok(req) => {
                let kind = kind_name(&req.msg);
                self.meter.request(kind, Dir::In, "ok");
                let started = Instant::now();
                let reply = self.handler.handle(&self.ep, req.msg.clone()).await;
                let ok = !matches!(reply, EpReply::Error(_));
                self.meter.request(kind, Dir::Reply, result_of(ok));
                self.meter.timed(kind, started.elapsed());
                Some(req.reply(now_ms(), reply))
            }
            Err(_) => {
                self.meter.request("unreadable", Dir::In, "bad");
                None
            }
        }
    }

    pub async fn run(mut self, mut inbound: mpsc::Receiver<String>, outbound: mpsc::Sender<Out>) {
        loop {
            tokio::select! {
                frame = inbound.recv() => {
                    let Some(frame) = frame else { break };
                    if let Some(reply) = self.serve(&frame).await {
                        if outbound.send(Out::Reply(reply)).await.is_err() {
                            break;
                        }
                    }
                }
                push = self.pushes.recv() => {
                    let Some(push) = push else { continue };
                    self.push_seq += 1;
                    let id = format!("{PUSH_ID_PREFIX}{}", self.push_seq);
                    if outbound.send(Out::Push(Envelope::new(id, now_ms(), push))).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const QUEUE: usize = 8;
    const WAIT: Duration = Duration::from_secs(2);
    const HELLO: &str = r#"{"v":1,"t":"ping","id":"a1","ts":1,"b":{"tunnels":0,"policy_ver":7}}"#;

    struct Echo;

    impl Handler for Echo {
        async fn handle(&self, _ep: &EpId, req: EpRequest) -> EpReply {
            match req {
                EpRequest::Ping { policy_ver, .. } => EpReply::Pong { policy_ver },
                _ => EpReply::StatusOk,
            }
        }
    }

    fn start() -> (
        mpsc::Sender<String>,
        mpsc::Sender<EpPush>,
        mpsc::Receiver<Out>,
    ) {
        let (in_tx, in_rx) = mpsc::channel(QUEUE);
        let (push_tx, push_rx) = mpsc::channel(QUEUE);
        let (out_tx, out_rx) = mpsc::channel(QUEUE);
        let s = Session::new(EpId::new("ep-1"), Echo, push_rx);
        tokio::spawn(s.run(in_rx, out_tx));
        (in_tx, push_tx, out_rx)
    }

    async fn next(rx: &mut mpsc::Receiver<Out>) -> Out {
        tokio::time::timeout(WAIT, rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn a_request_gets_a_reply_with_the_same_id() {
        let (inb, _p, mut out) = start();
        inb.send(HELLO.to_string()).await.unwrap();
        match next(&mut out).await {
            Out::Reply(r) => {
                assert_eq!(r.id, "a1");
                assert_eq!(r.msg, EpReply::Pong { policy_ver: 7 });
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_push_is_delivered() {
        let (_i, push, mut out) = start();
        push.send(EpPush::PolicyUpdate { ver: 9 }).await.unwrap();
        match next(&mut out).await {
            Out::Push(p) => assert_eq!(p.msg, EpPush::PolicyUpdate { ver: 9 }),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unreadable_frame_is_skipped_and_the_session_goes_on() {
        let (inb, _p, mut out) = start();
        inb.send("not json".to_string()).await.unwrap();
        inb.send(HELLO.to_string()).await.unwrap();
        assert!(matches!(next(&mut out).await, Out::Reply(r) if r.id == "a1"));
    }

    #[tokio::test]
    async fn the_session_ends_when_the_connection_closes() {
        let (inb, push, mut out) = start();
        drop(inb);
        drop(push);
        assert!(tokio::time::timeout(WAIT, out.recv())
            .await
            .unwrap()
            .is_none());
    }

    #[test]
    fn every_request_kind_has_a_name() {
        assert_eq!(kind_name(&EpRequest::AuthStart), "auth.start");
        assert_eq!(kind_name(&EpRequest::SuspendAck), "suspend.ack");
    }
}
