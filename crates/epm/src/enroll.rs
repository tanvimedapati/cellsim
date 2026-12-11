use crate::endpoints::EndpointStore;
use crate::regional::RegionalClient;
use common::pki::serial_of;
use proto::ep::RegisterReply;
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{KeysetReply, KeysetReq, RegisterReq};

pub struct Enrolling<R, E> {
    inner: R,
    endpoints: E,
}

impl<R, E> Enrolling<R, E> {
    pub fn new(inner: R, endpoints: E) -> Self {
        Self { inner, endpoints }
    }
}

fn down(msg: impl Into<String>) -> ErrorReply {
    ErrorReply::new(ErrorCode::UpstreamUnavailable, msg)
}

impl<R, E> RegionalClient for Enrolling<R, E>
where
    R: RegionalClient + Send + Sync,
    E: EndpointStore + Send + Sync,
{
    async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
        let reply = self.inner.register(req).await?;
        let serial = serial_of(&reply.client_cert).ok_or_else(|| down("bad client certificate"))?;
        self.endpoints
            .add(&reply.ep_id, &reply.tenant, &serial)
            .await
            .map_err(|e| down(e.0))?;
        Ok(reply)
    }

    async fn keyset(&self, req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
        self.inner.keyset(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints::PgEndpoints;
    use common::config::Settings;
    use proto::ep::Device;
    use rcgen::{CertificateParams, KeyPair};
    use rcp_stub::ca::TestCa;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::sync::atomic::{AtomicU32, Ordering};

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TENANT: &str = "T1";
    const NOW: u64 = 1_800_000_000;
    const LIFE: u64 = 3600;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct Issuer {
        ep: String,
        ca: TestCa,
        bad: bool,
    }

    impl RegionalClient for Issuer {
        async fn register(&self, req: &RegisterReq) -> Result<RegisterReply, ErrorReply> {
            if self.bad {
                return Err(ErrorReply::new(ErrorCode::TokenUsed, "used"));
            }
            let issued = self.ca.issue(&req.csr, &self.ep, NOW).unwrap();
            Ok(RegisterReply {
                ep_id: self.ep.clone(),
                tenant: TENANT.into(),
                client_cert: issued.cert_pem,
                ca_chain: self.ca.ca_pem(),
                cells: vec![],
                policy_ver: 1,
            })
        }

        async fn keyset(&self, _req: &KeysetReq) -> Result<KeysetReply, ErrorReply> {
            Err(down("unused"))
        }
    }

    struct Fix {
        wrap: Enrolling<Issuer, PgEndpoints>,
        eps: PgEndpoints,
        ep: String,
        pool: sqlx::PgPool,
    }

    async fn fix(bad: bool) -> Fix {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
        let eps = PgEndpoints::connect(HOST, port, user, db).await.unwrap();
        let opts = PgConnectOptions::new()
            .host(HOST)
            .port(port)
            .username(user)
            .database(db);
        let pool = PgPoolOptions::new().connect_with(opts).await.unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let ep = format!("r-{}-{n}", std::process::id());
        let issuer = Issuer {
            ep: ep.clone(),
            ca: TestCa::new("ca", LIFE).unwrap(),
            bad,
        };
        Fix {
            wrap: Enrolling::new(issuer, eps.clone()),
            eps,
            ep,
            pool,
        }
    }

    async fn clean(f: &Fix) {
        sqlx::query("DELETE FROM endpoints WHERE ep_id = $1")
            .bind(&f.ep)
            .execute(&f.pool)
            .await
            .unwrap();
    }

    fn request() -> RegisterReq {
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(Vec::<String>::new()).unwrap();
        RegisterReq {
            cell: "cell-1".into(),
            token: "t".into(),
            csr: p.serialize_request(&key).unwrap().pem().unwrap(),
            device: Device {
                os: "linux".into(),
                agent_ver: "1".into(),
                host: "h".into(),
            },
        }
    }

    #[tokio::test]
    async fn adds() {
        let f = fix(false).await;
        let reply = f.wrap.register(&request()).await.unwrap();
        let rec = f.eps.get(&f.ep).await.unwrap().unwrap();
        assert_eq!(rec.tenant, TENANT);
        let row = sqlx::query("SELECT cert_serial FROM endpoints WHERE ep_id = $1")
            .bind(&f.ep)
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let stored: String = sqlx::Row::get(&row, "cert_serial");
        assert_eq!(Some(stored), serial_of(&reply.client_cert));
        clean(&f).await;
    }

    #[tokio::test]
    async fn refused() {
        let f = fix(true).await;
        let err = f.wrap.register(&request()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::TokenUsed);
        assert!(f.eps.get(&f.ep).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn twice() {
        let f = fix(false).await;
        f.wrap.register(&request()).await.unwrap();
        f.wrap.register(&request()).await.unwrap();
        assert!(f.eps.get(&f.ep).await.unwrap().is_some());
        clean(&f).await;
    }
}
