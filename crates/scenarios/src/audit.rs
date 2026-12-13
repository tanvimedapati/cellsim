use common::config::Settings;
use serde::Serialize;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

const HOST: &str = "127.0.0.1";
const OK_EVENT: &str = "auth.ok";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DoubleUse {
    pub consumed: i64,
    pub ok_rows: i64,
    pub used_twice: i64,
}

pub async fn double_use(cfg: &Settings) -> Result<DoubleUse, String> {
    let opts = PgConnectOptions::new()
        .host(HOST)
        .port(cfg.db.pg_port)
        .username(&cfg.db.pg_user)
        .database(&cfg.db.cell_db);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .map_err(|e| e.to_string())?;
    let one = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .bind(OK_EVENT)
                .fetch_one(&pool)
                .await
                .map_err(|e| e.to_string())
        }
    };
    let consumed =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM kauth WHERE used_at IS NOT NULL")
            .fetch_one(&pool)
            .await
            .map_err(|e| e.to_string())?;
    let ok_rows = one("SELECT count(*) FROM audit WHERE event = $1").await?;
    let used_twice = one(
        "SELECT count(*) FROM (SELECT detail FROM audit WHERE event = $1 \
         GROUP BY detail HAVING count(*) > 1) t",
    )
    .await?;
    Ok(DoubleUse {
        consumed,
        ok_rows,
        used_twice,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: &str = include_str!("../../../config/lab-1k.toml");

    #[tokio::test]
    async fn counts() {
        let cfg = Settings::parse(LAB, "lab-1k").unwrap();
        let before = double_use(&cfg).await.unwrap();
        assert!(before.consumed >= 0 && before.ok_rows >= 0);
        assert!(before.used_twice >= 0);
    }

    #[tokio::test]
    async fn catches() {
        let cfg = Settings::parse(LAB, "lab-1k").unwrap();
        let opts = PgConnectOptions::new()
            .host(HOST)
            .port(cfg.db.pg_port)
            .username(&cfg.db.pg_user)
            .database(&cfg.db.cell_db);
        let pool = PgPoolOptions::new().connect_with(opts).await.unwrap();
        let tag = format!("dup-test-{}", std::process::id());
        let before = double_use(&cfg).await.unwrap();
        for _ in 0..2 {
            sqlx::query("INSERT INTO audit (ep_id, event, detail) VALUES ($1, $2, $3)")
                .bind(&tag)
                .bind(OK_EVENT)
                .bind(&tag)
                .execute(&pool)
                .await
                .unwrap();
        }
        let after = double_use(&cfg).await.unwrap();
        sqlx::query("DELETE FROM audit WHERE ep_id = $1")
            .bind(&tag)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(after.used_twice, before.used_twice + 1);
        assert_eq!(after.ok_rows, before.ok_rows + 2);
    }
}
