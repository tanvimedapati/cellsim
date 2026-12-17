use proto::admin::EndpointStatus;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use std::future::Future;

const POOL_SIZE: u32 = 8;
const ACTIVE: &str = "active";
const SUSPENDED: &str = "suspended";
const ONCE_WINDOW_S: i64 = 10;

#[derive(Debug)]
pub struct EndpointError(pub String);

impl From<sqlx::Error> for EndpointError {
    fn from(e: sqlx::Error) -> Self {
        EndpointError(e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpRecord {
    pub tenant: String,
    pub status: EndpointStatus,
}

fn status_text(s: EndpointStatus) -> &'static str {
    match s {
        EndpointStatus::Active => ACTIVE,
        EndpointStatus::Suspended => SUSPENDED,
    }
}

fn status_of(text: &str) -> Result<EndpointStatus, EndpointError> {
    match text {
        ACTIVE => Ok(EndpointStatus::Active),
        SUSPENDED => Ok(EndpointStatus::Suspended),
        other => Err(EndpointError(format!("unknown status {other}"))),
    }
}

pub trait EndpointStore {
    fn add(
        &self,
        ep_id: &str,
        tenant: &str,
        cert_serial: &str,
    ) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn get(
        &self,
        ep_id: &str,
    ) -> impl Future<Output = Result<Option<EpRecord>, EndpointError>> + Send;

    fn set_status(
        &self,
        ep_id: &str,
        status: EndpointStatus,
    ) -> impl Future<Output = Result<bool, EndpointError>> + Send;

    fn touch(&self, ep_id: &str) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn set_policy_acked(
        &self,
        ep_id: &str,
        ver: u64,
    ) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn audit(
        &self,
        ep_id: &str,
        event: &str,
        detail: &str,
    ) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn audit_once(
        &self,
        ep_id: &str,
        event: &str,
        detail: &str,
    ) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn set_serial(
        &self,
        ep_id: &str,
        serial: &str,
    ) -> impl Future<Output = Result<(), EndpointError>> + Send;

    fn revoke_keys(&self, ep_id: &str) -> impl Future<Output = Result<u64, EndpointError>> + Send;
}

#[derive(Clone)]
pub struct PgEndpoints {
    pool: PgPool,
}

impl PgEndpoints {
    pub async fn connect(
        host: &str,
        port: u16,
        user: &str,
        db: &str,
    ) -> Result<Self, EndpointError> {
        let opts = PgConnectOptions::new()
            .host(host)
            .port(port)
            .username(user)
            .database(db);
        let pool = PgPoolOptions::new()
            .max_connections(POOL_SIZE)
            .connect_with(opts)
            .await?;
        Ok(Self { pool })
    }
}

impl EndpointStore for PgEndpoints {
    async fn add(&self, ep_id: &str, tenant: &str, cert_serial: &str) -> Result<(), EndpointError> {
        sqlx::query(
            "INSERT INTO endpoints (ep_id, tenant, status, cert_serial) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (ep_id) DO UPDATE SET tenant = EXCLUDED.tenant, \
             cert_serial = EXCLUDED.cert_serial",
        )
        .bind(ep_id)
        .bind(tenant)
        .bind(ACTIVE)
        .bind(cert_serial)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get(&self, ep_id: &str) -> Result<Option<EpRecord>, EndpointError> {
        let row = sqlx::query("SELECT tenant, status FROM endpoints WHERE ep_id = $1")
            .bind(ep_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let status: String = row.get("status");
        Ok(Some(EpRecord {
            tenant: row.get("tenant"),
            status: status_of(&status)?,
        }))
    }

    async fn set_status(&self, ep_id: &str, status: EndpointStatus) -> Result<bool, EndpointError> {
        let done = sqlx::query("UPDATE endpoints SET status = $2 WHERE ep_id = $1")
            .bind(ep_id)
            .bind(status_text(status))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    async fn set_policy_acked(&self, ep_id: &str, ver: u64) -> Result<(), EndpointError> {
        sqlx::query("UPDATE endpoints SET policy_ver_acked = GREATEST(policy_ver_acked, $2) WHERE ep_id = $1")
            .bind(ep_id)
            .bind(ver as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn touch(&self, ep_id: &str) -> Result<(), EndpointError> {
        sqlx::query("UPDATE endpoints SET last_seen = now() WHERE ep_id = $1")
            .bind(ep_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    async fn audit(&self, ep_id: &str, event: &str, detail: &str) -> Result<(), EndpointError> {
        sqlx::query("INSERT INTO audit (ep_id, event, detail) VALUES ($1, $2, $3)")
            .bind(ep_id)
            .bind(event)
            .bind(detail)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn audit_once(
        &self,
        ep_id: &str,
        event: &str,
        detail: &str,
    ) -> Result<(), EndpointError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1 || '/' || $2))")
            .bind(ep_id)
            .bind(event)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit (ep_id, event, detail) SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM audit WHERE ep_id = $1 AND event = $2 AND ts > now() - make_interval(secs => ($4::bigint)::int))",
        )
        .bind(ep_id)
        .bind(event)
        .bind(detail)
        .bind(ONCE_WINDOW_S)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn revoke_keys(&self, ep_id: &str) -> Result<u64, EndpointError> {
        let done = sqlx::query(
            "UPDATE key_sets SET state = 'revoked' WHERE ep_id = $1 AND state = 'active'",
        )
        .bind(ep_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    async fn set_serial(&self, ep_id: &str, serial: &str) -> Result<(), EndpointError> {
        sqlx::query("UPDATE endpoints SET cert_serial = $2 WHERE ep_id = $1")
            .bind(ep_id)
            .bind(serial)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::config::Settings;
    use std::sync::atomic::{AtomicU32, Ordering};

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TENANT: &str = "T1";
    const SERIAL: &str = "0a1b2c";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct Fix {
        store: PgEndpoints,
        ep: String,
    }

    async fn fix() -> Fix {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
        let store = PgEndpoints::connect(HOST, port, user, db).await.unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let ep = format!("e-{}-{n}", std::process::id());
        Fix { store, ep }
    }

    async fn clean(f: &Fix) {
        sqlx::query("DELETE FROM endpoints WHERE ep_id = $1")
            .bind(&f.ep)
            .execute(&f.store.pool)
            .await
            .unwrap();
    }

    async fn column(f: &Fix, name: &str) -> Option<String> {
        let sql = format!("SELECT {name}::text AS v FROM endpoints WHERE ep_id = $1");
        let row = sqlx::query(&sql)
            .bind(&f.ep)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
        row.get("v")
    }

    #[tokio::test]
    async fn added() {
        let f = fix().await;
        f.store.add(&f.ep, TENANT, SERIAL).await.unwrap();
        let want = EpRecord {
            tenant: TENANT.into(),
            status: EndpointStatus::Active,
        };
        assert_eq!(f.store.get(&f.ep).await.unwrap(), Some(want));
        assert_eq!(column(&f, "cert_serial").await.as_deref(), Some(SERIAL));
        clean(&f).await;
    }

    #[tokio::test]
    async fn unknown() {
        let f = fix().await;
        assert_eq!(f.store.get(&f.ep).await.unwrap(), None);
    }

    #[tokio::test]
    async fn suspend() {
        let f = fix().await;
        f.store.add(&f.ep, TENANT, SERIAL).await.unwrap();
        assert!(f
            .store
            .set_status(&f.ep, EndpointStatus::Suspended)
            .await
            .unwrap());
        let got = f.store.get(&f.ep).await.unwrap().unwrap();
        assert_eq!(got.status, EndpointStatus::Suspended);
        assert!(f
            .store
            .set_status(&f.ep, EndpointStatus::Active)
            .await
            .unwrap());
        let got = f.store.get(&f.ep).await.unwrap().unwrap();
        assert_eq!(got.status, EndpointStatus::Active);
        clean(&f).await;
    }

    #[tokio::test]
    async fn nobody() {
        let f = fix().await;
        let done = f.store.set_status(&f.ep, EndpointStatus::Suspended).await;
        assert!(!done.unwrap());
    }

    #[tokio::test]
    async fn again() {
        let f = fix().await;
        f.store.add(&f.ep, TENANT, SERIAL).await.unwrap();
        f.store
            .set_status(&f.ep, EndpointStatus::Suspended)
            .await
            .unwrap();
        f.store.add(&f.ep, TENANT, "ff").await.unwrap();
        let got = f.store.get(&f.ep).await.unwrap().unwrap();
        assert_eq!(got.status, EndpointStatus::Suspended);
        assert_eq!(column(&f, "cert_serial").await.as_deref(), Some("ff"));
        clean(&f).await;
    }

    #[tokio::test]
    async fn seen() {
        let f = fix().await;
        f.store.add(&f.ep, TENANT, SERIAL).await.unwrap();
        assert_eq!(column(&f, "last_seen").await, None);
        f.store.touch(&f.ep).await.unwrap();
        assert!(column(&f, "last_seen").await.is_some());
        clean(&f).await;
    }

    #[test]
    fn texts() {
        assert_eq!(status_of("active").unwrap(), EndpointStatus::Active);
        assert_eq!(status_of("suspended").unwrap(), EndpointStatus::Suspended);
        assert!(status_of("gone").is_err());
        assert_eq!(status_text(EndpointStatus::Suspended), "suspended");
    }
}
