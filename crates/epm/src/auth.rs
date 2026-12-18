use crate::ledger::{Consumed, KeyLedger};
use crate::nonce::NonceStore;
use crate::verify::{KeyVerifier, VerifyError};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::metrics::Meter;
use proto::error::ErrorCode;

const MODULE: &str = "epm";

#[derive(Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: String,
    pub expires_in_s: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Granted {
    pub keys_left: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    NonceUnknown,
    BadMac,
    KeyUsed,
    KeysetExpired,
    ChallengeOpen,
    Internal(String),
}

impl AuthError {
    pub fn code(&self) -> ErrorCode {
        match self {
            AuthError::NonceUnknown => ErrorCode::NonceUnknown,
            AuthError::BadMac => ErrorCode::BadMac,
            AuthError::KeyUsed => ErrorCode::KeyUsed,
            AuthError::KeysetExpired => ErrorCode::KeysetExpired,
            AuthError::ChallengeOpen => ErrorCode::Overloaded,
            AuthError::Internal(_) => ErrorCode::UpstreamUnavailable,
        }
    }

    fn event(&self) -> &'static str {
        match self {
            AuthError::NonceUnknown => "auth.nonce_unknown",
            AuthError::BadMac => "auth.bad_mac",
            AuthError::KeyUsed => "auth.key_used",
            AuthError::KeysetExpired => "auth.keyset_expired",
            AuthError::ChallengeOpen => "auth.challenge_open",
            AuthError::Internal(_) => "auth.internal",
        }
    }
}

const KEYSET_LOST: &str = "keyset.lost";

fn internal(e: impl std::fmt::Debug) -> AuthError {
    AuthError::Internal(format!("{e:?}"))
}

pub struct Authenticator<N, V, L> {
    nonces: N,
    verifier: V,
    ledger: L,
    nonce_ttl_s: u64,
    nonce_bytes: usize,
}

impl<N: NonceStore, V: KeyVerifier, L: KeyLedger> Authenticator<N, V, L> {
    pub fn new(nonces: N, verifier: V, ledger: L, nonce_ttl_s: u64, nonce_bytes: usize) -> Self {
        Self {
            nonces,
            verifier,
            ledger,
            nonce_ttl_s,
            nonce_bytes,
        }
    }

    pub async fn challenge(&self, ep_id: &str) -> Result<Challenge, AuthError> {
        let mut raw = vec![0u8; self.nonce_bytes];
        getrandom::getrandom(&mut raw).map_err(internal)?;
        let ttl = self.nonce_ttl_s;
        if !self.nonces.put(ep_id, &raw, ttl).await.map_err(internal)? {
            return Err(AuthError::ChallengeOpen);
        }
        Ok(Challenge {
            nonce: STANDARD.encode(&raw),
            expires_in_s: ttl,
        })
    }

    pub async fn answer(
        &self,
        ep_id: &str,
        nonce_b64: &str,
        set_id: &str,
        idx: u32,
        mac_hex: &str,
    ) -> Result<Granted, AuthError> {
        let stored = self.nonces.take(ep_id).await.map_err(internal)?;
        let sent = STANDARD.decode(nonce_b64).ok();
        let nonce = match (stored, sent) {
            (Some(a), Some(b)) if a == b => a,
            _ => {
                return self
                    .refuse(ep_id, AuthError::NonceUnknown, set_id, idx)
                    .await
            }
        };
        let mut checked = self.verifier.verify(set_id, idx, &nonce, ep_id, mac_hex);
        if matches!(checked, Err(VerifyError::NoKey)) && self.verifier.fetch(set_id).await {
            checked = self.verifier.verify(set_id, idx, &nonce, ep_id, mac_hex);
        }
        match checked {
            Ok(()) => {}
            Err(VerifyError::NoKey) => {
                if self
                    .ledger
                    .mark_lost(ep_id, set_id)
                    .await
                    .map_err(internal)?
                {
                    self.ledger
                        .audit(ep_id, KEYSET_LOST, set_id)
                        .await
                        .map_err(internal)?;
                }
                return self
                    .refuse(ep_id, AuthError::KeysetExpired, set_id, idx)
                    .await;
            }
            Err(VerifyError::BadMac) => {
                return self.refuse(ep_id, AuthError::BadMac, set_id, idx).await
            }
        }
        match self.ledger.consume(set_id, idx).await.map_err(internal)? {
            Consumed::Ok => Meter::new(MODULE).kauth_consumed(),
            Consumed::KeyUsed => {
                Meter::new(MODULE).kauth_reuse_refused();
                return self.refuse(ep_id, AuthError::KeyUsed, set_id, idx).await;
            }
            Consumed::SetExpired | Consumed::Unknown => {
                return self
                    .refuse(ep_id, AuthError::KeysetExpired, set_id, idx)
                    .await
            }
        }
        let keys_left = self.ledger.keys_left(set_id).await.map_err(internal)?;
        self.ledger
            .audit(ep_id, "auth.ok", &format!("{set_id}:{idx}"))
            .await
            .map_err(internal)?;
        Ok(Granted { keys_left })
    }

    async fn refuse(
        &self,
        ep_id: &str,
        why: AuthError,
        set_id: &str,
        idx: u32,
    ) -> Result<Granted, AuthError> {
        self.ledger
            .audit(ep_id, why.event(), &format!("{set_id}:{idx}"))
            .await
            .map_err(internal)?;
        Err(why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::PgLedger;
    use crate::nonce::RedisNonceStore;
    use crate::verify::SoftVerifier;
    use common::config::Settings;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use sqlx::{PgPool, Row};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const LAB_1K: &str = include_str!("../../../config/lab-1k.toml");
    const HOST: &str = "127.0.0.1";
    const TENANT: &str = "T1";
    const COUNT: u32 = 5;
    const LIFE_S: u64 = 1500;
    const PAST_S: u64 = 3600;
    const SHORT_TTL: u64 = 1;
    const WAIT_PAST_TTL: Duration = Duration::from_millis(1500);

    static NEXT: AtomicU32 = AtomicU32::new(0);

    type Auth = Authenticator<RedisNonceStore, SoftVerifier, PgLedger>;

    struct Rig {
        auth: Auth,
        pool: PgPool,
        ep: String,
        set: String,
    }

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn key(i: u32) -> Vec<u8> {
        vec![i as u8 + 1; 32]
    }

    fn mac(i: u32, nonce_b64: &str, ep: &str) -> String {
        let nonce = STANDARD.decode(nonce_b64).unwrap();
        let mut m = Hmac::<Sha256>::new_from_slice(&key(i)).unwrap();
        m.update(&nonce);
        m.update(ep.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    const HELD_S: u64 = 1500;

    async fn rig_with(ttl: u64, issued: u64, expires: u64) -> Rig {
        build(ttl, issued, expires, true).await
    }

    async fn build(ttl: u64, issued: u64, expires: u64, held: bool) -> Rig {
        let cfg = Settings::parse(LAB_1K, "lab-1k").unwrap();
        let (port, user, db) = (cfg.db.pg_port, &cfg.db.pg_user, &cfg.db.cell_db);
        let ledger = PgLedger::connect(HOST, port, user, db).await.unwrap();
        let nonces = RedisNonceStore::connect(HOST, cfg.db.redis_port)
            .await
            .unwrap();
        let opts = PgConnectOptions::new()
            .host(HOST)
            .port(port)
            .username(user)
            .database(db);
        let pool = PgPoolOptions::new().connect_with(opts).await.unwrap();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let ep = format!("a-{}-{n}", std::process::id());
        let set = format!("s-{ep}");
        sqlx::query("INSERT INTO endpoints (ep_id, tenant, status) VALUES ($1, $2, 'active')")
            .bind(&ep)
            .bind(TENANT)
            .execute(&pool)
            .await
            .unwrap();
        ledger
            .store_set(&ep, &set, COUNT, issued, expires)
            .await
            .unwrap();
        let verifier = SoftVerifier::new();
        if held {
            verifier.install(&set, (0..COUNT).map(key).collect(), HELD_S);
        }
        let auth = Authenticator::new(nonces, verifier, ledger, ttl, cfg.auth.nonce_bytes);
        Rig {
            auth,
            pool,
            ep,
            set,
        }
    }

    async fn rig() -> Rig {
        let t = now_s();
        rig_with(30, t, t + LIFE_S).await
    }

    async fn clean(r: &Rig) {
        for q in [
            "DELETE FROM audit WHERE ep_id = $1",
            "DELETE FROM kauth WHERE set_id IN (SELECT set_id FROM key_sets WHERE ep_id = $1)",
            "DELETE FROM key_sets WHERE ep_id = $1",
            "DELETE FROM endpoints WHERE ep_id = $1",
        ] {
            sqlx::query(q).bind(&r.ep).execute(&r.pool).await.unwrap();
        }
    }

    async fn go(r: &Rig, i: u32) -> Result<Granted, AuthError> {
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let m = mac(i, &c.nonce, &r.ep);
        r.auth.answer(&r.ep, &c.nonce, &r.set, i, &m).await
    }

    async fn events(r: &Rig) -> Vec<String> {
        sqlx::query("SELECT event FROM audit WHERE ep_id = $1 ORDER BY id")
            .bind(&r.ep)
            .fetch_all(&r.pool)
            .await
            .unwrap()
            .iter()
            .map(|row| row.get("event"))
            .collect()
    }

    async fn state_of(r: &Rig, set: &str) -> String {
        sqlx::query("SELECT state FROM key_sets WHERE set_id = $1")
            .bind(set)
            .fetch_one(&r.pool)
            .await
            .unwrap()
            .get("state")
    }

    #[tokio::test]
    async fn key_lost() {
        let t = now_s();
        let r = build(30, t, t + LIFE_S, false).await;
        assert_eq!(go(&r, 0).await, Err(AuthError::KeysetExpired));
        assert_eq!(state_of(&r, &r.set).await, "lost");
        let seen = events(&r).await;
        assert!(seen.contains(&"keyset.lost".to_string()));
        assert!(seen.contains(&"auth.keyset_expired".to_string()));
        clean(&r).await;
    }

    #[tokio::test]
    async fn not_my_set() {
        let t = now_s();
        let mine = build(30, t, t + LIFE_S, true).await;
        let other = build(30, t, t + LIFE_S, false).await;
        let c = mine.auth.challenge(&mine.ep).await.unwrap();
        let m = mac(0, &c.nonce, &mine.ep);
        let got = mine
            .auth
            .answer(&mine.ep, &c.nonce, &other.set, 0, &m)
            .await;
        assert_eq!(got, Err(AuthError::KeysetExpired));
        assert_eq!(state_of(&other, &other.set).await, "active");
        clean(&mine).await;
        clean(&other).await;
    }

    #[tokio::test]
    async fn gone_already() {
        let t = now_s();
        let r = build(30, t - 2 * LIFE_S, t - LIFE_S, false).await;
        assert_eq!(go(&r, 0).await, Err(AuthError::KeysetExpired));
        assert_eq!(state_of(&r, &r.set).await, "active");
        clean(&r).await;
    }

    #[tokio::test]
    async fn ok() {
        let r = rig().await;
        assert_eq!(
            go(&r, 0).await,
            Ok(Granted {
                keys_left: COUNT - 1
            })
        );
        clean(&r).await;
    }

    #[tokio::test]
    async fn left() {
        let r = rig().await;
        go(&r, 0).await.unwrap();
        assert_eq!(
            go(&r, 1).await,
            Ok(Granted {
                keys_left: COUNT - 2
            })
        );
        clean(&r).await;
    }

    #[tokio::test]
    async fn fresh() {
        let r = rig().await;
        let c = r.auth.challenge(&r.ep).await.unwrap();
        assert_eq!(c.expires_in_s, 30);
        assert_eq!(STANDARD.decode(&c.nonce).unwrap().len(), 32);
        clean(&r).await;
    }

    #[tokio::test]
    async fn replay() {
        let r = rig().await;
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let m = mac(0, &c.nonce, &r.ep);
        let first = r.auth.answer(&r.ep, &c.nonce, &r.set, 0, &m).await;
        assert!(first.is_ok());
        let again = r.auth.answer(&r.ep, &c.nonce, &r.set, 0, &m).await;
        assert_eq!(again, Err(AuthError::NonceUnknown));
        clean(&r).await;
    }

    #[tokio::test]
    async fn reuse() {
        let r = rig().await;
        go(&r, 0).await.unwrap();
        assert_eq!(go(&r, 0).await, Err(AuthError::KeyUsed));
        clean(&r).await;
    }

    #[tokio::test]
    async fn bad() {
        let r = rig().await;
        assert!(go(&r, 4).await.is_ok());
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let wrong = mac(3, &c.nonce, &r.ep);
        let got = r.auth.answer(&r.ep, &c.nonce, &r.set, 0, &wrong).await;
        assert_eq!(got, Err(AuthError::BadMac));
        clean(&r).await;
    }

    #[tokio::test]
    async fn kept() {
        let r = rig().await;
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let wrong = mac(3, &c.nonce, &r.ep);
        r.auth.answer(&r.ep, &c.nonce, &r.set, 0, &wrong).await.ok();
        assert!(go(&r, 0).await.is_ok());
        clean(&r).await;
    }

    #[tokio::test]
    async fn late() {
        let t = now_s();
        let r = rig_with(SHORT_TTL, t, t + LIFE_S).await;
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let m = mac(0, &c.nonce, &r.ep);
        tokio::time::sleep(WAIT_PAST_TTL).await;
        let got = r.auth.answer(&r.ep, &c.nonce, &r.set, 0, &m).await;
        assert_eq!(got, Err(AuthError::NonceUnknown));
        clean(&r).await;
    }

    #[tokio::test]
    async fn swap() {
        let r = rig().await;
        r.auth.challenge(&r.ep).await.unwrap();
        let other = STANDARD.encode([9u8; 32]);
        let m = mac(0, &other, &r.ep);
        let got = r.auth.answer(&r.ep, &other, &r.set, 0, &m).await;
        assert_eq!(got, Err(AuthError::NonceUnknown));
        clean(&r).await;
    }

    #[tokio::test]
    async fn junk() {
        let r = rig().await;
        r.auth.challenge(&r.ep).await.unwrap();
        let got = r.auth.answer(&r.ep, "!!!", &r.set, 0, "00").await;
        assert_eq!(got, Err(AuthError::NonceUnknown));
        clean(&r).await;
    }

    #[tokio::test]
    async fn none() {
        let r = rig().await;
        let nonce = STANDARD.encode([1u8; 32]);
        let m = mac(0, &nonce, &r.ep);
        let got = r.auth.answer(&r.ep, &nonce, &r.set, 0, &m).await;
        assert_eq!(got, Err(AuthError::NonceUnknown));
        clean(&r).await;
    }

    #[tokio::test]
    async fn open() {
        let r = rig().await;
        let first = r.auth.challenge(&r.ep).await.unwrap();
        assert_eq!(r.auth.challenge(&r.ep).await, Err(AuthError::ChallengeOpen));
        let m = mac(0, &first.nonce, &r.ep);
        let got = r.auth.answer(&r.ep, &first.nonce, &r.set, 0, &m).await;
        assert!(got.is_ok());
        assert!(r.auth.challenge(&r.ep).await.is_ok());
        clean(&r).await;
    }

    #[tokio::test]
    async fn aged() {
        let t = now_s();
        let r = rig_with(30, t - PAST_S, t - 1).await;
        assert_eq!(go(&r, 0).await, Err(AuthError::KeysetExpired));
        clean(&r).await;
    }

    #[tokio::test]
    async fn unknown() {
        let r = rig().await;
        let c = r.auth.challenge(&r.ep).await.unwrap();
        let m = mac(0, &c.nonce, &r.ep);
        let got = r.auth.answer(&r.ep, &c.nonce, "s-none", 0, &m).await;
        assert_eq!(got, Err(AuthError::KeysetExpired));
        clean(&r).await;
    }

    #[tokio::test]
    async fn trail() {
        let r = rig().await;
        go(&r, 0).await.unwrap();
        go(&r, 0).await.unwrap_err();
        let want = ["auth.ok", "auth.key_used"];
        assert_eq!(events(&r).await, want);
        clean(&r).await;
    }

    #[test]
    fn codes() {
        assert_eq!(AuthError::NonceUnknown.code(), ErrorCode::NonceUnknown);
        assert_eq!(AuthError::BadMac.code(), ErrorCode::BadMac);
        assert_eq!(AuthError::KeyUsed.code(), ErrorCode::KeyUsed);
        assert_eq!(AuthError::KeysetExpired.code(), ErrorCode::KeysetExpired);
        assert_eq!(AuthError::ChallengeOpen.code(), ErrorCode::Overloaded);
        let down = AuthError::Internal("x".into()).code();
        assert_eq!(down, ErrorCode::UpstreamUnavailable);
    }
}
