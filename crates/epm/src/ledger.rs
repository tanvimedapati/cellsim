use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use std::future::Future;

const POOL_SIZE: u32 = 8;

#[derive(Debug)]
pub struct LedgerError(pub String);

impl From<sqlx::Error> for LedgerError {
    fn from(e: sqlx::Error) -> Self {
        LedgerError(e.to_string())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Consumed {
    Ok,
    KeyUsed,
    SetExpired,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestSet {
    pub set_id: String,
    pub active: bool,
    pub expires_at_s: u64,
}

pub trait KeyLedger {
    fn store_set(
        &self,
        ep_id: &str,
        set_id: &str,
        count: u32,
        issued_at_s: u64,
        expires_at_s: u64,
    ) -> impl Future<Output = Result<(), LedgerError>> + Send;

    fn consume(
        &self,
        set_id: &str,
        idx: u32,
    ) -> impl Future<Output = Result<Consumed, LedgerError>> + Send;

    fn keys_left(&self, set_id: &str) -> impl Future<Output = Result<u32, LedgerError>> + Send;

    fn mark_lost(
        &self,
        ep_id: &str,
        set_id: &str,
    ) -> impl Future<Output = Result<bool, LedgerError>> + Send;

    fn lose_active(&self, ep_id: &str) -> impl Future<Output = Result<u32, LedgerError>> + Send;

    fn sets_since(
        &self,
        ep_id: &str,
        since_s: u64,
    ) -> impl Future<Output = Result<u32, LedgerError>> + Send;

    fn latest_set(
        &self,
        ep_id: &str,
    ) -> impl Future<Output = Result<Option<LatestSet>, LedgerError>> + Send;

    fn audit(
        &self,
        ep_id: &str,
        event: &str,
        detail: &str,
    ) -> impl Future<Output = Result<(), LedgerError>> + Send;
}

#[derive(Clone)]
pub struct PgLedger {
    pool: PgPool,
}

impl PgLedger {
    pub async fn connect(host: &str, port: u16, user: &str, db: &str) -> Result<Self, LedgerError> {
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

    async fn why_not(&self, set_id: &str, idx: u32) -> Result<Consumed, LedgerError> {
        let row = sqlx::query(
            "SELECT s.state, s.expires_at <= now() AS past, \
             k.idx IS NOT NULL AS has_key, k.used_at IS NOT NULL AS used \
             FROM key_sets s LEFT JOIN kauth k ON k.set_id = s.set_id AND k.idx = $2 \
             WHERE s.set_id = $1",
        )
        .bind(set_id)
        .bind(idx as i32)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(Consumed::Unknown);
        };
        let state: String = row.get("state");
        let past: bool = row.get("past");
        let has_key: bool = row.get("has_key");
        let used: bool = row.get("used");
        Ok(if !has_key {
            Consumed::Unknown
        } else if used {
            Consumed::KeyUsed
        } else if past || state != "active" {
            Consumed::SetExpired
        } else {
            Consumed::KeyUsed
        })
    }
}

impl KeyLedger for PgLedger {
    async fn store_set(
        &self,
        ep_id: &str,
        set_id: &str,
        count: u32,
        issued_at_s: u64,
        expires_at_s: u64,
    ) -> Result<(), LedgerError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO key_sets (set_id, ep_id, issued_at, expires_at, state) \
             VALUES ($1, $2, to_timestamp($3::bigint::double precision), \
             to_timestamp($4::bigint::double precision), 'active')",
        )
        .bind(set_id)
        .bind(ep_id)
        .bind(issued_at_s as i64)
        .bind(expires_at_s as i64)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO kauth (set_id, idx) SELECT $1, g FROM generate_series(0, $2 - 1) g",
        )
        .bind(set_id)
        .bind(count as i32)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn consume(&self, set_id: &str, idx: u32) -> Result<Consumed, LedgerError> {
        let hit = sqlx::query(
            "UPDATE kauth k SET used_at = now() FROM key_sets s \
             WHERE k.set_id = s.set_id AND k.set_id = $1 AND k.idx = $2 \
             AND k.used_at IS NULL AND s.state = 'active' AND s.expires_at > now() \
             RETURNING 1",
        )
        .bind(set_id)
        .bind(idx as i32)
        .fetch_optional(&self.pool)
        .await?;
        if hit.is_none() {
            return self.why_not(set_id, idx).await;
        }
        sqlx::query(
            "UPDATE key_sets SET state = 'used_up' WHERE set_id = $1 AND state = 'active' \
             AND NOT EXISTS (SELECT 1 FROM kauth WHERE set_id = $1 AND used_at IS NULL)",
        )
        .bind(set_id)
        .execute(&self.pool)
        .await?;
        Ok(Consumed::Ok)
    }
    async fn mark_lost(&self, ep_id: &str, set_id: &str) -> Result<bool, LedgerError> {
        let hit = sqlx::query(
            "UPDATE key_sets SET state = 'lost' WHERE set_id = $1 AND ep_id = $2 \
             AND state = 'active' AND expires_at > now() RETURNING 1",
        )
        .bind(set_id)
        .bind(ep_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(hit.is_some())
    }

    async fn lose_active(&self, ep_id: &str) -> Result<u32, LedgerError> {
        let hit = sqlx::query(
            "UPDATE key_sets SET state = 'lost' WHERE ep_id = $1 \
             AND state = 'active' AND expires_at > now() RETURNING 1",
        )
        .bind(ep_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(hit.len() as u32)
    }

    async fn keys_left(&self, set_id: &str) -> Result<u32, LedgerError> {
        let row =
            sqlx::query("SELECT count(*) AS n FROM kauth WHERE set_id = $1 AND used_at IS NULL")
                .bind(set_id)
                .fetch_one(&self.pool)
                .await?;
        let n: i64 = row.get("n");
        Ok(n as u32)
    }
    async fn sets_since(&self, ep_id: &str, since_s: u64) -> Result<u32, LedgerError> {
        let row = sqlx::query(
            "SELECT count(*) AS n FROM key_sets WHERE ep_id = $1 \
             AND issued_at > to_timestamp($2::bigint::double precision)",
        )
        .bind(ep_id)
        .bind(since_s as i64)
        .fetch_one(&self.pool)
        .await?;
        let n: i64 = row.get("n");
        Ok(n as u32)
    }

    async fn latest_set(&self, ep_id: &str) -> Result<Option<LatestSet>, LedgerError> {
        let row = sqlx::query(
            "SELECT set_id, state, extract(epoch from expires_at)::bigint AS exp \
             FROM key_sets WHERE ep_id = $1 ORDER BY issued_at DESC, set_id DESC LIMIT 1",
        )
        .bind(ep_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| {
            let state: String = r.get("state");
            let exp: i64 = r.get("exp");
            LatestSet {
                set_id: r.get("set_id"),
                active: state == "active",
                expires_at_s: exp as u64,
            }
        }))
    }

    async fn audit(&self, ep_id: &str, event: &str, detail: &str) -> Result<(), LedgerError> {
        sqlx::query("INSERT INTO audit (ep_id, event, detail) VALUES ($1, $2, $3)")
            .bind(ep_id)
            .bind(event)
            .bind(detail)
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
    use std::time::{SystemTime, UNIX_EPOCH};

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TENANT: &str = "T1";
    const COUNT: u32 = 5;
    const LIFE_S: u64 = 1500;
    const PAST_S: u64 = 3600;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct Fix {
        led: PgLedger,
        ep: String,
        set: String,
    }

    async fn fix_with(issued: u64, expires: u64) -> Fix {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let led = PgLedger::connect(HOST, cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db)
            .await
            .unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let ep = format!("l-{}-{n}", std::process::id());
        let set = format!("s-{ep}");
        sqlx::query("INSERT INTO endpoints (ep_id, tenant, status) VALUES ($1, $2, 'active')")
            .bind(&ep)
            .bind(TENANT)
            .execute(&led.pool)
            .await
            .unwrap();
        led.store_set(&ep, &set, COUNT, issued, expires)
            .await
            .unwrap();
        Fix { led, ep, set }
    }

    async fn fix() -> Fix {
        let t = now_s();
        fix_with(t, t + LIFE_S).await
    }

    async fn clean(f: &Fix) {
        let p = &f.led.pool;
        for q in [
            "DELETE FROM audit WHERE ep_id = $1",
            "DELETE FROM kauth WHERE set_id IN (SELECT set_id FROM key_sets WHERE ep_id = $1)",
            "DELETE FROM key_sets WHERE ep_id = $1",
            "DELETE FROM endpoints WHERE ep_id = $1",
        ] {
            sqlx::query(q).bind(&f.ep).execute(p).await.unwrap();
        }
    }

    async fn state(f: &Fix) -> String {
        sqlx::query("SELECT state FROM key_sets WHERE set_id = $1")
            .bind(&f.set)
            .fetch_one(&f.led.pool)
            .await
            .unwrap()
            .get("state")
    }

    #[tokio::test]
    async fn first() {
        let f = fix().await;
        assert_eq!(f.led.consume(&f.set, 0).await.unwrap(), Consumed::Ok);
        clean(&f).await;
    }

    #[tokio::test]
    async fn twice() {
        let f = fix().await;
        f.led.consume(&f.set, 2).await.unwrap();
        assert_eq!(f.led.consume(&f.set, 2).await.unwrap(), Consumed::KeyUsed);
        clean(&f).await;
    }

    #[tokio::test]
    async fn apart() {
        let f = fix().await;
        f.led.consume(&f.set, 0).await.unwrap();
        assert_eq!(f.led.consume(&f.set, 1).await.unwrap(), Consumed::Ok);
        clean(&f).await;
    }

    #[tokio::test]
    async fn unknown() {
        let f = fix().await;
        assert_eq!(f.led.consume("s-none", 0).await.unwrap(), Consumed::Unknown);
        assert_eq!(
            f.led.consume(&f.set, COUNT).await.unwrap(),
            Consumed::Unknown
        );
        clean(&f).await;
    }

    #[tokio::test]
    async fn expired() {
        let t = now_s();
        let f = fix_with(t - PAST_S, t - 1).await;
        assert_eq!(
            f.led.consume(&f.set, 0).await.unwrap(),
            Consumed::SetExpired
        );
        clean(&f).await;
    }

    #[tokio::test]
    async fn all() {
        let f = fix().await;
        for i in 0..COUNT {
            assert_eq!(f.led.consume(&f.set, i).await.unwrap(), Consumed::Ok);
            assert_eq!(state(&f).await == "used_up", i == COUNT - 1);
        }
        clean(&f).await;
    }

    #[tokio::test]
    async fn after() {
        let f = fix().await;
        for i in 0..COUNT {
            f.led.consume(&f.set, i).await.unwrap();
        }
        assert_eq!(f.led.consume(&f.set, 0).await.unwrap(), Consumed::KeyUsed);
        clean(&f).await;
    }

    #[tokio::test]
    async fn race() {
        let f = fix().await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (l, s) = (f.led.clone(), f.set.clone());
            tasks.push(tokio::spawn(async move { l.consume(&s, 0).await.unwrap() }));
        }
        let mut wins = 0;
        for t in tasks {
            if t.await.unwrap() == Consumed::Ok {
                wins += 1;
            }
        }
        assert_eq!(wins, 1);
        clean(&f).await;
    }

    #[tokio::test]
    async fn rows() {
        let f = fix().await;
        let n: i64 = sqlx::query("SELECT count(*) AS n FROM kauth WHERE set_id = $1")
            .bind(&f.set)
            .fetch_one(&f.led.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(n, COUNT as i64);
        assert_eq!(state(&f).await, "active");
        clean(&f).await;
    }
    #[tokio::test]
    async fn left() {
        let f = fix().await;
        assert_eq!(f.led.keys_left(&f.set).await.unwrap(), COUNT);
        f.led.consume(&f.set, 0).await.unwrap();
        assert_eq!(f.led.keys_left(&f.set).await.unwrap(), COUNT - 1);
        clean(&f).await;
    }
    #[tokio::test]
    async fn since() {
        let f = fix().await;
        let t = now_s();
        assert_eq!(f.led.sets_since(&f.ep, t - 100).await.unwrap(), 1);
        assert_eq!(f.led.sets_since(&f.ep, t + 100).await.unwrap(), 0);
        clean(&f).await;
    }

    #[tokio::test]
    async fn latest() {
        let f = fix().await;
        let t = now_s();
        let newer = format!("{}-b", f.set);
        f.led
            .store_set(&f.ep, &newer, COUNT, t + 10, t + 10 + LIFE_S)
            .await
            .unwrap();
        let got = f.led.latest_set(&f.ep).await.unwrap().unwrap();
        assert_eq!(got.set_id, newer);
        assert!(got.active);
        assert_eq!(got.expires_at_s, t + 10 + LIFE_S);
        clean(&f).await;
    }

    #[tokio::test]
    async fn lost() {
        let f = fix().await;
        assert!(f.led.mark_lost(&f.ep, &f.set).await.unwrap());
        let got = f.led.latest_set(&f.ep).await.unwrap().unwrap();
        assert!(!got.active);
        assert!(!f.led.mark_lost(&f.ep, &f.set).await.unwrap());
        assert_eq!(
            f.led.consume(&f.set, 0).await.unwrap(),
            Consumed::SetExpired
        );
        clean(&f).await;
    }

    #[tokio::test]
    async fn lose_all_active() {
        let f = fix().await;
        assert_eq!(f.led.lose_active(&f.ep).await.unwrap(), 1);
        assert!(!f.led.latest_set(&f.ep).await.unwrap().unwrap().active);
        assert_eq!(f.led.lose_active(&f.ep).await.unwrap(), 0);
        clean(&f).await;
    }

    #[tokio::test]
    async fn lose_only_theirs() {
        let f = fix().await;
        assert_eq!(f.led.lose_active("someone-else").await.unwrap(), 0);
        assert!(f.led.latest_set(&f.ep).await.unwrap().unwrap().active);
        clean(&f).await;
    }

    #[tokio::test]
    async fn lost_not_theirs() {
        let f = fix().await;
        assert!(!f.led.mark_lost("someone-else", &f.set).await.unwrap());
        assert!(f.led.latest_set(&f.ep).await.unwrap().unwrap().active);
        clean(&f).await;
    }

    #[tokio::test]
    async fn latest_none() {
        let f = fix().await;
        clean(&f).await;
        assert_eq!(f.led.latest_set(&f.ep).await.unwrap(), None);
    }

    #[tokio::test]
    async fn note() {
        let f = fix().await;
        f.led.audit(&f.ep, "auth.ok", "set one").await.unwrap();
        let row = sqlx::query("SELECT event, detail FROM audit WHERE ep_id = $1")
            .bind(&f.ep)
            .fetch_one(&f.led.pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("event"), "auth.ok");
        assert_eq!(row.get::<String, _>("detail"), "set one");
        clean(&f).await;
    }
}
