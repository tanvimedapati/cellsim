use proto::policy::{PolicyBundle, SignedBundle};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    Older,
    Body,
    Db(String),
}

pub struct Held {
    pub signed: SignedBundle,
    pub bundle: PolicyBundle,
}

#[derive(Default)]
pub struct BundleStore {
    mem: Mutex<HashMap<String, Arc<Held>>>,
    pool: Option<PgPool>,
}

fn held(signed: SignedBundle) -> Result<Held, StoreError> {
    let bundle = serde_json::from_str(&signed.body).map_err(|_| StoreError::Body)?;
    Ok(Held { signed, bundle })
}

impl BundleStore {
    pub fn memory() -> Self {
        Self::default()
    }

    pub async fn open(pool: PgPool) -> Result<Self, StoreError> {
        let rows: Vec<(String, i64, String, String)> = sqlx::query_as(
            "SELECT DISTINCT ON (tenant) tenant, ver, body, sig FROM policy_bundles \
             ORDER BY tenant, ver DESC",
        )
        .fetch_all(&pool)
        .await
        .map_err(|e| StoreError::Db(e.to_string()))?;
        let mut mem = HashMap::new();
        for (tenant, ver, body, sig) in rows {
            let signed = SignedBundle {
                ver: ver as u64,
                body,
                sig,
            };
            mem.insert(tenant, Arc::new(held(signed)?));
        }
        Ok(Self {
            mem: Mutex::new(mem),
            pool: Some(pool),
        })
    }

    pub fn get(&self, tenant: &str) -> Option<Arc<Held>> {
        self.mem.lock().unwrap().get(tenant).cloned()
    }

    pub fn all(&self) -> Vec<Arc<Held>> {
        self.mem.lock().unwrap().values().cloned().collect()
    }

    pub fn ver(&self, tenant: &str) -> Option<u64> {
        self.get(tenant).map(|h| h.signed.ver)
    }

    pub async fn put(&self, signed: SignedBundle) -> Result<bool, StoreError> {
        let new = held(signed)?;
        let tenant = new.bundle.tenant.clone();
        {
            let mut mem = self.mem.lock().unwrap();
            match mem.get(&tenant).map(|h| h.signed.ver) {
                Some(cur) if cur > new.signed.ver => return Err(StoreError::Older),
                Some(cur) if cur == new.signed.ver => return Ok(false),
                _ => {}
            }
            mem.insert(
                tenant.clone(),
                Arc::new(Held {
                    signed: new.signed.clone(),
                    bundle: new.bundle.clone(),
                }),
            );
        }
        if let Some(pool) = &self.pool {
            sqlx::query(
                "INSERT INTO policy_bundles (tenant, ver, body, sig) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(&tenant)
            .bind(new.signed.ver as i64)
            .bind(&new.signed.body)
            .bind(&new.signed.sig)
            .execute(pool)
            .await
            .map_err(|e| StoreError::Db(e.to_string()))?;
        }
        Ok(true)
    }
}
