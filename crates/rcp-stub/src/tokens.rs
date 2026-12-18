use proto::error::ErrorCode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

pub const TOKEN_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enrol {
    pub tenant: String,
    pub group: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Pending,
    Used,
    Expired,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub enrol: Enrol,
    pub expires_at_s: u64,
    pub standing: Standing,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    enrol: Enrol,
    expires_at_s: u64,
    used: bool,
}

#[derive(Default)]
pub struct TokenStore {
    map: Mutex<HashMap<String, Entry>>,
}

impl TokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn rows(&self) -> Vec<(String, Entry)> {
        self.lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn restore(&self, rows: Vec<(String, Entry)>) {
        self.lock().extend(rows);
    }

    pub fn make(
        &self,
        tenant: &str,
        group: &str,
        count: u32,
        ttl_s: u64,
        now_s: u64,
    ) -> Result<Vec<String>, getrandom::Error> {
        let mut out = Vec::with_capacity(count as usize);
        let mut map = self.lock();
        for _ in 0..count {
            let mut raw = [0u8; TOKEN_BYTES];
            getrandom::getrandom(&mut raw)?;
            let token = hex::encode(raw);
            map.insert(
                token.clone(),
                Entry {
                    enrol: Enrol {
                        tenant: tenant.to_string(),
                        group: group.to_string(),
                        label: None,
                    },
                    expires_at_s: now_s + ttl_s,
                    used: false,
                },
            );
            out.push(token);
        }
        Ok(out)
    }

    pub fn make_labelled(
        &self,
        tenant: &str,
        group: &str,
        label: &str,
        ttl_s: u64,
        now_s: u64,
    ) -> Result<Option<String>, getrandom::Error> {
        let mut map = self.lock();
        if map
            .values()
            .any(|e| e.enrol.label.as_deref() == Some(label))
        {
            return Ok(None);
        }
        let mut raw = [0u8; TOKEN_BYTES];
        getrandom::getrandom(&mut raw)?;
        let token = hex::encode(raw);
        map.insert(
            token.clone(),
            Entry {
                enrol: Enrol {
                    tenant: tenant.to_string(),
                    group: group.to_string(),
                    label: Some(label.to_string()),
                },
                expires_at_s: now_s + ttl_s,
                used: false,
            },
        );
        Ok(Some(token))
    }

    pub fn by_label(&self, label: &str, now_s: u64) -> Option<Seen> {
        let map = self.lock();
        let e = map
            .values()
            .find(|e| e.enrol.label.as_deref() == Some(label))?;
        let standing = if e.used {
            Standing::Used
        } else if now_s >= e.expires_at_s {
            Standing::Expired
        } else {
            Standing::Pending
        };
        Some(Seen {
            enrol: e.enrol.clone(),
            expires_at_s: e.expires_at_s,
            standing,
        })
    }

    pub fn check(&self, token: &str, now_s: u64) -> Result<(), ErrorCode> {
        verdict(self.lock().get(token), now_s)
    }

    pub fn peek(&self, token: &str, now_s: u64) -> Result<Enrol, ErrorCode> {
        let map = self.lock();
        let entry = map.get(token);
        verdict(entry, now_s)?;
        entry
            .map(|e| e.enrol.clone())
            .ok_or(ErrorCode::TokenInvalid)
    }

    pub fn take(&self, token: &str, now_s: u64) -> Result<Enrol, ErrorCode> {
        let mut map = self.lock();
        verdict(map.get(token), now_s)?;
        let e = map.get_mut(token).ok_or(ErrorCode::TokenInvalid)?;
        e.used = true;
        Ok(e.enrol.clone())
    }
}

fn verdict(e: Option<&Entry>, now_s: u64) -> Result<(), ErrorCode> {
    let e = e.ok_or(ErrorCode::TokenInvalid)?;
    if e.used {
        Err(ErrorCode::TokenUsed)
    } else if now_s >= e.expires_at_s {
        Err(ErrorCode::TokenExpired)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    const NOW: u64 = 100;
    const TTL: u64 = 60;
    const COUNT: u32 = 100;
    const THREADS: usize = 8;

    fn one(s: &TokenStore) -> String {
        s.make("T1", "finance", 1, TTL, NOW).unwrap().remove(0)
    }

    #[test]
    fn make() {
        let s = TokenStore::new();
        let t = s.make("T1", "finance", COUNT, TTL, NOW).unwrap();
        assert_eq!(t.len(), COUNT as usize);
        assert!(t.iter().all(|x| x.len() == TOKEN_BYTES * 2));
    }

    #[test]
    fn unique() {
        let s = TokenStore::new();
        let mut t = s.make("T1", "finance", COUNT, TTL, NOW).unwrap();
        t.sort();
        t.dedup();
        assert_eq!(t.len(), COUNT as usize);
    }

    #[test]
    fn take() {
        let s = TokenStore::new();
        let t = one(&s);
        let e = s.take(&t, NOW).unwrap();
        assert_eq!((e.tenant.as_str(), e.group.as_str()), ("T1", "finance"));
    }

    #[test]
    fn used() {
        let s = TokenStore::new();
        let t = one(&s);
        s.take(&t, NOW).unwrap();
        assert_eq!(s.take(&t, NOW), Err(ErrorCode::TokenUsed));
    }

    #[test]
    fn unknown() {
        let s = TokenStore::new();
        assert_eq!(s.take("nope", NOW), Err(ErrorCode::TokenInvalid));
    }

    #[test]
    fn expired() {
        let s = TokenStore::new();
        let t = one(&s);
        assert_eq!(s.take(&t, NOW + TTL), Err(ErrorCode::TokenExpired));
    }

    #[test]
    fn last_second() {
        let s = TokenStore::new();
        let t = one(&s);
        assert!(s.take(&t, NOW + TTL - 1).is_ok());
    }

    #[test]
    fn check() {
        let s = TokenStore::new();
        let t = one(&s);
        assert_eq!(s.check(&t, NOW), Ok(()));
        assert!(s.take(&t, NOW).is_ok());
    }

    #[test]
    fn spent() {
        let s = TokenStore::new();
        let t = one(&s);
        s.take(&t, NOW).unwrap();
        assert_eq!(s.check(&t, NOW), Err(ErrorCode::TokenUsed));
    }

    #[test]
    fn race() {
        let s = Arc::new(TokenStore::new());
        let t = one(&s);
        let hands: Vec<_> = (0..THREADS)
            .map(|_| {
                let (s, t) = (s.clone(), t.clone());
                thread::spawn(move || s.take(&t, NOW).is_ok())
            })
            .collect();
        let wins = hands
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn restored() {
        let a = TokenStore::new();
        let t = a
            .make_labelled("T1", "g", "pre-1", TTL, NOW)
            .unwrap()
            .unwrap();
        let b = TokenStore::new();
        b.restore(a.rows());
        assert_eq!(
            b.by_label("pre-1", NOW).unwrap().standing,
            Standing::Pending
        );
        assert!(b.take(&t, NOW).is_ok());
        assert_eq!(b.by_label("pre-1", NOW).unwrap().standing, Standing::Used);
    }

    #[test]
    fn labelled() {
        let s = TokenStore::new();
        let t = s
            .make_labelled("T1", "g", "pre-1", TTL, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(
            s.by_label("pre-1", NOW).unwrap().standing,
            Standing::Pending
        );
        assert_eq!(
            s.by_label("pre-1", NOW + TTL).unwrap().standing,
            Standing::Expired
        );
        let who = s.take(&t, NOW).unwrap();
        assert_eq!(who.label.as_deref(), Some("pre-1"));
        assert_eq!(s.by_label("pre-1", NOW).unwrap().standing, Standing::Used);
        assert!(s.by_label("nope", NOW).is_none());
    }

    #[test]
    fn label_once() {
        let s = TokenStore::new();
        assert!(s
            .make_labelled("T1", "g", "pre-1", TTL, NOW)
            .unwrap()
            .is_some());
        assert!(s
            .make_labelled("T1", "g", "pre-1", TTL, NOW)
            .unwrap()
            .is_none());
    }
}
