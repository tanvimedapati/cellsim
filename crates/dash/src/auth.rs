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
        }
    }

    pub fn login(&self, name: &str, password: &str, console: &str) -> Option<(String, Who)> {
        let u = self
            .users
            .iter()
            .find(|u| same(&u.name, name) && same(&u.password, password) && u.console == console)?;
        let who = Who {
            name: u.name.clone(),
            role: u.role.clone(),
            admin: u.role == "admin" || u.role == "viewer",
            write: u.role == "admin",
            tenant: u.tenant.clone(),
            console: u.console.clone(),
        };
        let mut raw = [0u8; TOKEN_BYTES];
        getrandom::getrandom(&mut raw).ok()?;
        let token = hex::encode(raw);
        let mut live = self.live.lock().ok()?;
        live.retain(|_, (_, at)| at.elapsed() < self.ttl);
        live.insert(token.clone(), (who.clone(), Instant::now()));
        Some((token, who))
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
