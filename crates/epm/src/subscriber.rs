use crate::bundles::MemBundles;
use crate::endpoints::EndpointStore;
use crate::push::{fanout_policy, Acks, Fanned, Registry};
use futures_util::StreamExt;
use proto::admin::EndpointStatus;
use proto::ep::EpPush;
use proto::policy::SignedBundle;
use proto::regional::{
    ControlEvent, ControlKind, BUNDLE_KEY_PREFIX, CONTROL_CHANNEL, POLICY_CHANNEL_PREFIX,
};
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client};
use std::sync::Arc;
use std::time::Duration;

const RETRY: Duration = Duration::from_secs(1);
const SUSPEND_REASON: &str = "suspended by admin";
const REISSUE_REASON: &str = "new keys issued by admin";
const REVOKED_EVENT: &str = "keys.revoked";
const REISSUED_EVENT: &str = "keys.reissue";

#[derive(Debug)]
pub struct SubError(pub String);

impl From<redis::RedisError> for SubError {
    fn from(e: redis::RedisError) -> Self {
        SubError(e.to_string())
    }
}

pub struct Subscriber<E> {
    client: Client,
    conn: ConnectionManager,
    endpoints: E,
    bundles: Arc<MemBundles>,
    registry: Registry,
    acks: Arc<Acks>,
    public_hex: String,
}

impl<E: EndpointStore + Send + Sync + 'static> Subscriber<E> {
    pub async fn connect(
        host: &str,
        port: u16,
        endpoints: E,
        bundles: Arc<MemBundles>,
        registry: Registry,
        acks: Arc<Acks>,
        public_hex: String,
    ) -> Result<Self, SubError> {
        let client = Client::open(format!("redis://{host}:{port}"))?;
        let conn = common::redis_conn::connect(host, port).await?;
        Ok(Self {
            client,
            conn,
            endpoints,
            bundles,
            registry,
            acks,
            public_hex,
        })
    }

    async fn read_bundle(&self, tenant: &str) -> Result<Option<SignedBundle>, SubError> {
        let mut c = self.conn.clone();
        let text: Option<String> = c.get(format!("{BUNDLE_KEY_PREFIX}{tenant}")).await?;
        let Some(text) = text else { return Ok(None) };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| SubError(e.to_string()))
    }

    pub async fn load_all(&self) -> Result<usize, SubError> {
        let mut c = self.conn.clone();
        let keys: Vec<String> = c.keys(format!("{BUNDLE_KEY_PREFIX}*")).await?;
        let mut loaded = 0;
        for key in keys {
            let tenant = key.trim_start_matches(BUNDLE_KEY_PREFIX);
            if let Some(signed) = self.read_bundle(tenant).await? {
                if self.bundles.put_signed(&self.public_hex, signed).is_ok() {
                    loaded += 1;
                }
            }
        }
        Ok(loaded)
    }

    pub async fn on_policy(&self, tenant: &str) -> Result<Fanned, SubError> {
        let signed = self
            .read_bundle(tenant)
            .await?
            .ok_or_else(|| SubError("bundle missing".into()))?;
        let ver = self
            .bundles
            .put_signed(&self.public_hex, signed)
            .map_err(|e| SubError(format!("{e:?}")))?;
        Ok(fanout_policy(&self.registry, &self.acks, tenant, ver))
    }

    pub async fn on_control(&self, ev: ControlEvent) -> Result<(), SubError> {
        let Some(ep) = ev.ep_id else { return Ok(()) };
        match ev.kind {
            ControlKind::RevokeKeyset => {
                let n = self
                    .endpoints
                    .revoke_keys(&ep)
                    .await
                    .map_err(|e| SubError(e.0))?;
                let _ = self
                    .endpoints
                    .audit_once(&ep, REVOKED_EVENT, &format!("{n} sets"))
                    .await;
                return Ok(());
            }
            ControlKind::IssueKeyset => {
                let _ = self.endpoints.audit_once(&ep, REISSUED_EVENT, "").await;
                let again = EpPush::Reauth {
                    reason: REISSUE_REASON.into(),
                };
                if !self.registry.push_ep(&ep, again) {
                    self.endpoints
                        .revoke_keys(&ep)
                        .await
                        .map_err(|e| SubError(e.0))?;
                }
                return Ok(());
            }
            _ => {}
        }
        let status = match ev.kind {
            ControlKind::Suspend => EndpointStatus::Suspended,
            ControlKind::Resume => EndpointStatus::Active,
            _ => return Ok(()),
        };
        self.endpoints
            .set_status(&ep, status)
            .await
            .map_err(|e| SubError(e.0))?;
        if status == EndpointStatus::Suspended {
            let why = EpPush::Suspend {
                reason: SUSPEND_REASON.into(),
            };
            self.registry.push_ep(&ep, why);
        }
        Ok(())
    }

    async fn dispatch(&self, channel: &str, payload: &str) {
        if channel == CONTROL_CHANNEL {
            if let Ok(ev) = serde_json::from_str::<ControlEvent>(payload) {
                let _ = self.on_control(ev).await;
            }
        } else if let Some(tenant) = channel.strip_prefix(POLICY_CHANNEL_PREFIX) {
            let _ = self.on_policy(tenant).await;
        }
    }

    async fn listen(&self) -> Result<(), SubError> {
        let mut sub = self.client.get_async_pubsub().await?;
        sub.psubscribe(format!("{POLICY_CHANNEL_PREFIX}*")).await?;
        sub.subscribe(CONTROL_CHANNEL).await?;
        let _ = self.load_all().await;
        let mut stream = sub.on_message();
        while let Some(msg) = stream.next().await {
            let payload: String = msg.get_payload().unwrap_or_default();
            self.dispatch(msg.get_channel_name(), &payload).await;
        }
        Ok(())
    }

    pub async fn run(self) {
        loop {
            let _ = self.listen().await;
            tokio::time::sleep(RETRY).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints::PgEndpoints;
    use common::config::Settings;
    use common::sign::{public_hex, sign, Seed};
    use proto::policy::PolicyBundle;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::mpsc;

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const SEED: Seed = [3; 32];
    const WAIT: Duration = Duration::from_secs(3);
    const QUEUE: usize = 8;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct Rig {
        sub: Subscriber<PgEndpoints>,
        eps: PgEndpoints,
        conn: ConnectionManager,
        bundles: Arc<MemBundles>,
        registry: Registry,
        tenant: String,
        ep: String,
        rx: mpsc::Receiver<EpPush>,
    }

    fn signed(tenant: &str, ver: u64) -> SignedBundle {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let b: PolicyBundle = common::policy::from_settings(&cfg, tenant, ver);
        let body = serde_json::to_string(&b).unwrap();
        SignedBundle {
            ver,
            sig: sign(&SEED, &body),
            body,
        }
    }

    async fn rig() -> Rig {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let tenant = format!("TST{}x{n}", std::process::id());
        let ep = format!("ep-sub-{}-{n}", std::process::id());
        let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
        let eps = PgEndpoints::connect(HOST, port, user, db).await.unwrap();
        eps.add(&ep, &tenant, "0a").await.unwrap();
        let bundles = Arc::new(MemBundles::new());
        let registry = Registry::default();
        let sub = Subscriber::connect(
            HOST,
            cfg.db.redis_port,
            eps.clone(),
            bundles.clone(),
            registry.clone(),
            Arc::new(Acks::default()),
            public_hex(&SEED),
        )
        .await
        .unwrap();
        let (tx, rx) = mpsc::channel(QUEUE);
        registry.attach(&ep, &tenant, tx);
        let conn = sub.conn.clone();
        Rig {
            sub,
            eps,
            conn,
            bundles,
            registry,
            tenant,
            ep,
            rx,
        }
    }

    async fn publish_bundle(r: &Rig, ver: u64) {
        let mut c = r.conn.clone();
        let text = serde_json::to_string(&signed(&r.tenant, ver)).unwrap();
        c.set::<_, _, ()>(format!("bundle:{}", r.tenant), text)
            .await
            .unwrap();
    }

    async fn clean(r: &Rig) {
        let mut c = r.conn.clone();
        c.del::<_, ()>(format!("bundle:{}", r.tenant))
            .await
            .unwrap();
        r.eps
            .set_status(&r.ep, EndpointStatus::Active)
            .await
            .unwrap();
        let opts = sqlx::postgres::PgConnectOptions::new()
            .host(HOST)
            .port(Settings::parse(LAB_1K, "lab-1k").unwrap().db.pg_port)
            .username("cellsim")
            .database("cell");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::query("DELETE FROM endpoints WHERE ep_id = $1")
            .bind(&r.ep)
            .execute(&pool)
            .await
            .unwrap();
    }

    async fn next(rx: &mut mpsc::Receiver<EpPush>) -> EpPush {
        tokio::time::timeout(WAIT, rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn policy() {
        let mut r = rig().await;
        publish_bundle(&r, 4).await;
        let out = r.sub.on_policy(&r.tenant).await.unwrap();
        assert_eq!(out.sent, 1);
        assert_eq!(next(&mut r.rx).await, EpPush::PolicyUpdate { ver: 4 });
        assert_eq!(r.bundles.get_ver(&r.tenant), Some(4));
        clean(&r).await;
    }

    #[tokio::test]
    async fn forged() {
        let r = rig().await;
        let mut c = r.conn.clone();
        let mut bad = signed(&r.tenant, 4);
        bad.sig = sign(&[9; 32], &bad.body);
        let text = serde_json::to_string(&bad).unwrap();
        c.set::<_, _, ()>(format!("bundle:{}", r.tenant), text)
            .await
            .unwrap();
        assert!(r.sub.on_policy(&r.tenant).await.is_err());
        assert_eq!(r.bundles.get_ver(&r.tenant), None);
        clean(&r).await;
    }

    #[tokio::test]
    async fn missing() {
        let r = rig().await;
        assert!(r.sub.on_policy(&r.tenant).await.is_err());
        clean(&r).await;
    }

    #[tokio::test]
    async fn issue() {
        let mut r = rig().await;
        let ev = ControlEvent {
            kind: ControlKind::IssueKeyset,
            tenant: r.tenant.clone(),
            ep_id: Some(r.ep.clone()),
        };
        r.sub.on_control(ev).await.unwrap();
        assert!(matches!(next(&mut r.rx).await, EpPush::Reauth { .. }));
        clean(&r).await;
    }

    #[tokio::test]
    async fn revoke() {
        let r = rig().await;
        let ev = ControlEvent {
            kind: ControlKind::RevokeKeyset,
            tenant: r.tenant.clone(),
            ep_id: Some(r.ep.clone()),
        };
        r.sub.on_control(ev).await.unwrap();
        clean(&r).await;
    }

    #[tokio::test]
    async fn once() {
        let r = rig().await;
        let ev = || ControlEvent {
            kind: ControlKind::IssueKeyset,
            tenant: r.tenant.clone(),
            ep_id: Some(r.ep.clone()),
        };
        r.sub.on_control(ev()).await.unwrap();
        r.sub.on_control(ev()).await.unwrap();
        let opts = sqlx::postgres::PgConnectOptions::new()
            .host(HOST)
            .port(Settings::parse(LAB_1K, "lab-1k").unwrap().db.pg_port)
            .username("cellsim")
            .database("cell");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_with(opts)
            .await
            .unwrap();
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit WHERE ep_id = $1 AND event = $2")
                .bind(&r.ep)
                .bind(REISSUED_EVENT)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 1);
        sqlx::query("DELETE FROM audit WHERE ep_id = $1")
            .bind(&r.ep)
            .execute(&pool)
            .await
            .unwrap();
        clean(&r).await;
    }

    #[tokio::test]
    async fn suspend() {
        let mut r = rig().await;
        let ev = ControlEvent {
            kind: ControlKind::Suspend,
            tenant: r.tenant.clone(),
            ep_id: Some(r.ep.clone()),
        };
        r.sub.on_control(ev).await.unwrap();
        assert!(matches!(next(&mut r.rx).await, EpPush::Suspend { .. }));
        let rec = r.eps.get(&r.ep).await.unwrap().unwrap();
        assert_eq!(rec.status, EndpointStatus::Suspended);
        let back = ControlEvent {
            kind: ControlKind::Resume,
            tenant: r.tenant.clone(),
            ep_id: Some(r.ep.clone()),
        };
        r.sub.on_control(back).await.unwrap();
        let rec = r.eps.get(&r.ep).await.unwrap().unwrap();
        assert_eq!(rec.status, EndpointStatus::Active);
        assert!(r.rx.try_recv().is_err());
        clean(&r).await;
    }

    #[tokio::test]
    async fn live() {
        let mut r = rig().await;
        publish_bundle(&r, 6).await;
        let tenant = r.tenant.clone();
        let ep = r.ep.clone();
        let mut c = r.conn.clone();
        let registry = r.registry.clone();
        let sub = std::mem::replace(
            &mut r.sub,
            Subscriber::connect(
                HOST,
                Settings::parse(LAB_1K, "lab-1k").unwrap().db.redis_port,
                r.eps.clone(),
                r.bundles.clone(),
                registry,
                Arc::new(Acks::default()),
                public_hex(&SEED),
            )
            .await
            .unwrap(),
        );
        let task = tokio::spawn(sub.run());
        tokio::time::sleep(Duration::from_millis(500)).await;
        c.publish::<_, _, ()>(format!("policy:{tenant}"), r#"{"ver":6}"#)
            .await
            .unwrap();
        assert_eq!(next(&mut r.rx).await, EpPush::PolicyUpdate { ver: 6 });
        let ev = ControlEvent {
            kind: ControlKind::Suspend,
            tenant: tenant.clone(),
            ep_id: Some(ep),
        };
        c.publish::<_, _, ()>("ctl", serde_json::to_string(&ev).unwrap())
            .await
            .unwrap();
        assert!(matches!(next(&mut r.rx).await, EpPush::Suspend { .. }));
        task.abort();
        clean(&r).await;
    }
}
