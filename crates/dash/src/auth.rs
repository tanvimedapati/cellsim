use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN_BYTES: usize = 24;
const BEARER: &str = "Bearer ";
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Deserialize)]
pub struct User {
    pub name: String,
    pub password: String,
    pub role: String,
    pub tenant: String,
    pub console: String,
}

#[derive(Debug, Clone)]
pub struct Who {
    pub name: String,
    pub role: String,
    pub admin: bool,
    pub write: bool,
    pub tenant: String,
    pub console: String,
}

pub struct Sessions {
    users: Vec<User>,
    ttl: Duration,
    live: Mutex<HashMap<String, (Who, Instant)>>,
    misses: Mutex<HashMap<String, (u32, Instant)>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Wrong,
    Locked(u64),
}

fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

impl Sessions {
    pub fn new(users: Vec<User>, ttl: Duration) -> Self {
        Self {
            users,
            ttl,
            live: Mutex::new(HashMap::new()),
            misses: Mutex::new(HashMap::new()),
        }
    }

    fn key(name: &str, console: &str) -> String {
        format!("{console}/{name}")
    }

    fn locked(&self, key: &str) -> Option<u64> {
        let m = self.misses.lock().ok()?;
        let (n, at) = m.get(key)?;
        let left = LOCKOUT.checked_sub(at.elapsed())?;
        (*n >= MAX_FAILURES).then_some(left.as_secs() + 1)
    }

    fn miss(&self, key: &str) {
        if let Ok(mut m) = self.misses.lock() {
            m.retain(|_, (_, at)| at.elapsed() < LOCKOUT);
            let e = m.entry(key.to_string()).or_insert((0, Instant::now()));
            e.0 += 1;
            e.1 = Instant::now();
        }
    }

    pub fn login(
        &self,
        name: &str,
        password: &str,
        console: &str,
    ) -> Result<(String, Who), Refused> {
        let key = Self::key(name, console);
        if let Some(s) = self.locked(&key) {
            return Err(Refused::Locked(s));
        }
        let Some(u) = self
            .users
            .iter()
            .find(|u| same(&u.name, name) && same(&u.password, password) && u.console == console)
        else {
            self.miss(&key);
            return Err(Refused::Wrong);
        };
        if let Ok(mut m) = self.misses.lock() {
            m.remove(&key);
        }
        let who = Who {
            name: u.name.clone(),
            role: u.role.clone(),
            admin: u.role == "admin" || u.role == "viewer",
            write: u.role == "admin",
            tenant: u.tenant.clone(),
            console: u.console.clone(),
        };
        let mut raw = [0u8; TOKEN_BYTES];
        getrandom::getrandom(&mut raw).map_err(|_| Refused::Wrong)?;
        let token = hex::encode(raw);
        let mut live = self.live.lock().map_err(|_| Refused::Wrong)?;
        live.retain(|_, (_, at)| at.elapsed() < self.ttl);
        live.insert(token.clone(), (who.clone(), Instant::now()));
        Ok((token, who))
    }

    pub fn find(&self, token: &str) -> Option<Who> {
        let live = self.live.lock().ok()?;
        let (who, at) = live.get(token)?;
        (at.elapsed() < self.ttl).then(|| who.clone())
    }
}

fn who_of(s: &Sessions, req: &Request) -> Option<Who> {
    let h = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    s.find(h.strip_prefix(BEARER)?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Any,
    DashAdmin,
    DashWrite,
    DashTenant,
    Eki,
}

#[derive(Clone)]
pub struct Gate {
    pub sessions: Arc<Sessions>,
    pub need: Need,
}

fn allowed(w: &Who, n: Need) -> bool {
    match n {
        Need::Any => true,
        Need::DashAdmin => w.console == "dash" && w.admin,
        Need::DashWrite => w.console == "dash" && w.write,
        Need::DashTenant => w.console == "dash" && !w.admin,
        Need::Eki => w.console == "eki" && w.admin,
    }
}

pub async fn gate(
    State(g): State<Gate>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let who = who_of(&g.sessions, &req).ok_or(StatusCode::UNAUTHORIZED)?;
    if !allowed(&who, g.need) {
        return Err(StatusCode::FORBIDDEN);
    }
    req.extensions_mut().insert(who);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> Sessions {
        let u = User {
            name: "ann".into(),
            password: "pw".into(),
            role: "admin".into(),
            tenant: String::new(),
            console: "dash".into(),
        };
        Sessions::new(vec![u], Duration::from_secs(60))
    }

    #[test]
    fn good() {
        assert!(pool().login("ann", "pw", "dash").is_ok());
    }

    #[test]
    fn wrong() {
        assert_eq!(
            pool().login("ann", "no", "dash").unwrap_err(),
            Refused::Wrong
        );
    }

    #[test]
    fn locks() {
        let p = pool();
        for _ in 0..MAX_FAILURES {
            let _ = p.login("ann", "no", "dash");
        }
        assert!(matches!(
            p.login("ann", "pw", "dash"),
            Err(Refused::Locked(_))
        ));
    }

    #[test]
    fn under_limit() {
        let p = pool();
        for _ in 0..MAX_FAILURES - 1 {
            let _ = p.login("ann", "no", "dash");
        }
        assert!(p.login("ann", "pw", "dash").is_ok());
    }

    #[test]
    fn resets() {
        let p = pool();
        for _ in 0..MAX_FAILURES - 1 {
            let _ = p.login("ann", "no", "dash");
        }
        let _ = p.login("ann", "pw", "dash");
        for _ in 0..MAX_FAILURES - 1 {
            let _ = p.login("ann", "no", "dash");
        }
        assert!(p.login("ann", "pw", "dash").is_ok());
    }

    #[test]
    fn per_user() {
        let p = pool();
        for _ in 0..MAX_FAILURES {
            let _ = p.login("bob", "no", "dash");
        }
        assert!(p.login("ann", "pw", "dash").is_ok());
    }
}
