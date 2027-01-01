//! Sessions: sliding leases with a traffic tag, a scope view, settings and (with exec) Rhai
//! state. Persisted in `_kaged/sessions.json` so a respawned daemon keeps ids and tags.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_view::{Handle, Kind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::util::{now, rand_hex};

/// Session settings an agent may change (`kage session set k=v`).
pub(crate) const SETTINGS: &[(&str, &str)] = &[
    (
        "scope",
        "list views: `in` (default) hides out-of-scope traffic, `all` shows it",
    ),
    (
        "vault.reveal",
        "`never` refuses reveal calls, `always` unmasks all output; empty (default) masks output and allows audited per-call reveal",
    ),
    (
        "captcha.max_solves",
        "cap on 2Captcha solves for this session; empty = no cap",
    ),
    (
        "browser.max_running",
        "cap on browser profiles running at once when this session starts one; empty = no cap",
    ),
    (
        "scope.enforce",
        "`on` or `off`: refuse this session's sends, jobs and macros to out-of-scope or non-public targets; empty = scope.toml `enforce`",
    ),
    (
        "budget.requests",
        "cap on requests sent by send/exec/jobs for this session and the sessions it opens (counted in the project state, so restarts and subagents do not reset it); empty = no cap",
    ),
    (
        "scan.strength",
        "`low`, `medium` or `high`: payloads per active check for this session's scan jobs; empty = kage.toml scan.strength",
    ),
];

pub(crate) struct Session {
    pub id: String,
    pub key: String,
    pub name: String,
    pub parent: String,
    pub tag: String,
    pub ro: bool,
    pub created_at: i64,
    expires_at: AtomicI64,
    pub settings: Mutex<BTreeMap<String, String>>,
    /// Persistent Rhai state of `kage exec`.
    pub script: tokio::sync::Mutex<Option<kage_script::engine::SessionState>>,
    /// Vault values this session sent through placeholders: `(value, masked)`, masked in its
    /// views.
    pub masked: Mutex<Vec<(String, String)>>,
}

impl Session {
    pub(crate) fn handle(&self) -> String {
        Handle::new(Kind::Session, &self.id).to_string()
    }

    pub(crate) fn expires_at(&self) -> i64 {
        self.expires_at.load(Ordering::Relaxed)
    }

    pub(crate) fn setting(&self, k: &str) -> Option<String> {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(k)
            .cloned()
            .filter(|v| !v.is_empty())
    }

    /// The session's scope view (`in` unless set to `all`).
    pub(crate) fn scope_view(&self) -> kage_proxy::ScopeFilter {
        self.setting("scope")
            .and_then(|s| kage_proxy::ScopeFilter::parse(&s))
            .unwrap_or(kage_proxy::ScopeFilter::In)
    }

    pub(crate) fn to_rpc(&self, created: bool) -> kage_rpc::v1::Session {
        kage_rpc::v1::Session {
            handle: self.handle(),
            id: self.id.clone(),
            tag: self.tag.clone(),
            key: self.key.clone(),
            name: self.name.clone(),
            parent: if self.parent.is_empty() {
                String::new()
            } else {
                Handle::new(Kind::Session, &self.parent).to_string()
            },
            scope: self.scope_view().as_str().to_owned(),
            created_at: self.created_at,
            expires_at: self.expires_at(),
            ro: self.ro,
            created,
            settings: self
                .settings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    fn persisted(&self) -> Persisted {
        Persisted {
            id: self.id.clone(),
            key: self.key.clone(),
            name: self.name.clone(),
            parent: self.parent.clone(),
            tag: self.tag.clone(),
            ro: self.ro,
            created_at: self.created_at,
            expires_at: self.expires_at(),
            settings: self
                .settings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    fn from_persisted(p: Persisted) -> Self {
        Self {
            id: p.id,
            key: p.key,
            name: p.name,
            parent: p.parent,
            tag: p.tag,
            ro: p.ro,
            created_at: p.created_at,
            expires_at: AtomicI64::new(p.expires_at),
            settings: Mutex::new(p.settings),
            script: tokio::sync::Mutex::new(None),
            masked: Mutex::new(Vec::new()),
        }
    }

    /// Remembers sent vault values for masking (at most 256, the longest first wins).
    pub(crate) fn remember_secrets(&self, pairs: &[(String, String)]) {
        let mut m = self.masked.lock().unwrap_or_else(|e| e.into_inner());
        for (v, masked) in pairs {
            if v.len() >= 4 && !m.iter().any(|(x, _)| x == v) {
                m.push((v.clone(), masked.clone()));
            }
        }
        m.sort_by_key(|x| std::cmp::Reverse(x.0.len()));
        m.truncate(256);
    }

    /// Whether vault values print unmasked (`vault.reveal=always`); never in a read-only
    /// session.
    pub(crate) fn reveal_always(&self) -> bool {
        !self.ro && self.setting("vault.reveal").as_deref() == Some("always")
    }

    /// Whether vault plaintext reveals are forbidden (`vault.reveal=never`).
    pub(crate) fn reveal_never(&self) -> bool {
        self.setting("vault.reveal").as_deref() == Some("never")
    }
}

#[derive(Serialize, Deserialize)]
struct Persisted {
    id: String,
    key: String,
    name: String,
    parent: String,
    tag: String,
    ro: bool,
    created_at: i64,
    expires_at: i64,
    settings: BTreeMap<String, String>,
}

/// What `OpenSession` asks for.
#[derive(Debug, Default, Clone)]
pub(crate) struct OpenReq {
    pub key: String,
    pub parent: String,
    pub name: String,
    pub scope: String,
    pub ro: bool,
    /// Return the live session of `key` instead of opening another.
    pub reuse: bool,
}

pub(crate) struct Sessions {
    /// Lock order: `save_mu`, then `map`, then a session's `settings`.
    map: Mutex<HashMap<String, Arc<Session>>>,
    ttl: Duration,
    file: PathBuf,
    /// Serializes `save`: each write holds a snapshot no older than the previous one's.
    save_mu: Mutex<()>,
}

fn key_id(key: &str) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..4])
}

/// [`Sessions::resolve`] on a held map: id or handle, then the key's own id, then the oldest
/// session with that key.
fn resolve_in(map: &HashMap<String, Arc<Session>>, r: &str) -> Option<Arc<Session>> {
    let r = r.trim();
    if r.is_empty() {
        return None;
    }
    let id = Handle::id_of(r, Kind::Session)
        .map(|h| h.id)
        .unwrap_or_default();
    if let Some(s) = map.get(&id) {
        return Some(Arc::clone(s));
    }
    if let Some(s) = map.get(&key_id(r)).filter(|s| s.key == r) {
        return Some(Arc::clone(s));
    }
    map.values()
        .filter(|s| s.key == r)
        .min_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)))
        .cloned()
}

/// A random session id not in `map`.
fn fresh_id(map: &HashMap<String, Arc<Session>>) -> String {
    loop {
        let id = rand_hex(4);
        if !map.contains_key(&id) {
            return id;
        }
    }
}

impl Sessions {
    /// Loads the unexpired sessions of `file`.
    pub(crate) fn load(file: PathBuf, ttl: Duration) -> Self {
        let now = now();
        let map = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Persisted>>(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.expires_at > now)
            .map(|p| (p.id.clone(), Arc::new(Session::from_persisted(p))))
            .collect();
        Self {
            map: Mutex::new(map),
            ttl,
            file,
            save_mu: Mutex::new(()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn save(&self) {
        let _one = self.save_mu.lock().unwrap_or_else(|e| e.into_inner());
        let list: Vec<Persisted> = self.lock().values().map(|s| s.persisted()).collect();
        if let Ok(raw) = serde_json::to_vec(&list) {
            let _ = kage_rpc::paths::write_atomic_0600(&self.file, &raw);
        }
    }

    /// Finds a live session by handle, id or key.
    pub(crate) fn resolve(&self, r: &str) -> Option<Arc<Session>> {
        resolve_in(&self.lock(), r)
    }

    /// The live ancestors of `session_id`, nearest first (bounded at 256 hops).
    pub(crate) fn ancestors(&self, session_id: &str) -> Vec<String> {
        let map = self.lock();
        let mut out = Vec::new();
        let mut cur = session_id;
        for _ in 0..256 {
            let Some(s) = map.get(cur) else {
                break;
            };
            if s.parent.is_empty() || out.contains(&s.parent) {
                break;
            }
            out.push(s.parent.clone());
            cur = &s.parent;
        }
        out
    }

    /// Whether `ancestor_id` is an ancestor of live session `session_id` (bounded at 256 hops).
    pub(crate) fn is_ancestor(&self, ancestor_id: &str, session_id: &str) -> bool {
        let map = self.lock();
        let mut cur = session_id;
        for _ in 0..256 {
            let Some(s) = map.get(cur) else {
                return false;
            };
            if s.parent.is_empty() {
                return false;
            }
            if s.parent == ancestor_id {
                return true;
            }
            cur = &s.parent;
        }
        false
    }

    /// Opens a session; with `reuse`, returns the live session `key` names instead.
    pub(crate) fn open(&self, req: OpenReq) -> Result<(Arc<Session>, bool), String> {
        let k = req.key.trim();
        let scope = req.scope.trim();
        // One lock from the lookups to the insert: two opens of one key never both create it.
        let mut map = self.lock();
        // `<handle>#ro` (a linked project's read-only view of a session): a read-only child of
        // that live session, never a session of its own.
        let ro_view = k
            .strip_suffix("#ro")
            .filter(|base| base.starts_with("kage://") && req.ro && req.parent.trim().is_empty())
            .and_then(|base| resolve_in(&map, base));
        // Reusing `<handle>#ro` when `base` is already read-only returns `base` directly instead
        // of nesting another read-only child underneath it.
        if let Some(base) = &ro_view
            && req.reuse
            && base.ro
            && req.name.is_empty()
        {
            let wanted = if scope.is_empty() {
                None
            } else {
                Some(
                    kage_proxy::ScopeFilter::parse(scope)
                        .ok_or_else(|| format!("invalid scope view {:?} (in|all)", req.scope))?,
                )
            };
            if wanted.is_none_or(|w| w == base.scope_view()) {
                self.touch(base);
                return Ok((Arc::clone(base), false));
            }
        }
        let is_ro_view = ro_view.is_some();
        let parent = if let Some(base) = ro_view {
            Some(base)
        } else if req.parent.trim().is_empty() {
            None
        } else {
            Some(
                resolve_in(&map, &req.parent)
                    .ok_or_else(|| format!("parent session {} not found", req.parent))?,
            )
        };
        // A child of a read-only session is read-only.
        let ro = req.ro || parent.as_ref().is_some_and(|p| p.ro);
        if req.reuse
            && let Some(s) = resolve_in(&map, k)
        {
            if ro && !s.ro {
                return Err(format!(
                    "session {} is writable: a read-only open cannot reuse it",
                    s.handle()
                ));
            }
            if let Some(p) = &parent
                && s.parent != p.id
            {
                return Err(format!(
                    "session {} is not a child of {}: it cannot be reused as one",
                    s.handle(),
                    p.handle()
                ));
            }
            let mut changed = false;
            if !scope.is_empty() {
                let parsed = kage_proxy::ScopeFilter::parse(scope)
                    .ok_or_else(|| format!("invalid scope view {:?} (in|all)", req.scope))?;
                if s.ro && s.scope_view() != parsed {
                    return Err(format!(
                        "session {} is read-only: cannot change its scope view from {} to {}",
                        s.handle(),
                        s.scope_view().as_str(),
                        parsed.as_str()
                    ));
                }
                if !s.ro {
                    let mut settings = s.settings.lock().unwrap_or_else(|e| e.into_inner());
                    if settings.get("scope").map(String::as_str) != Some(parsed.as_str()) {
                        settings.insert("scope".to_owned(), parsed.as_str().to_owned());
                        changed = true;
                    }
                }
            }
            self.touch(&s);
            drop(map);
            if changed {
                self.save();
            }
            return Ok((s, false));
        }
        // A handle names a session kage opened with its own parent, read-only flag and
        // settings: recreating it under that name would drop all three.
        if k.starts_with("kage://") && !is_ro_view {
            return Err(format!(
                "session {k} is closed or expired: open a new session (hint: unset KAGE_SESSION; eval \"$(kage env)\")"
            ));
        }
        let mut settings = parent
            .as_ref()
            .map(|p| p.settings.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .unwrap_or_default();
        if !scope.is_empty() {
            let parsed = kage_proxy::ScopeFilter::parse(scope)
                .ok_or_else(|| format!("invalid scope view {:?} (in|all)", req.scope))?;
            settings.insert("scope".to_owned(), parsed.as_str().to_owned());
        }
        // A read-only session never inherits a reveal setting.
        if ro {
            settings.remove("vault.reveal");
        }
        // A new session never replaces a live one: a taken id gets a random one.
        let (id, key) = match &parent {
            None if !k.is_empty() => {
                let id = key_id(k);
                let id = if map.contains_key(&id) {
                    fresh_id(&map)
                } else {
                    id
                };
                (id, k.to_owned())
            }
            _ => {
                let id = fresh_id(&map);
                let key = if k.is_empty() {
                    format!("kage://s/{id}")
                } else {
                    k.to_owned()
                };
                (id, key)
            }
        };
        let now = now();
        let s = Arc::new(Session {
            tag: format!("agent-{id}"),
            id: id.clone(),
            key,
            name: req.name,
            parent: parent.map(|p| p.id.clone()).unwrap_or_default(),
            ro,
            created_at: now,
            expires_at: AtomicI64::new(self.lease_expiry(now)),
            settings: Mutex::new(settings),
            script: tokio::sync::Mutex::new(None),
            masked: Mutex::new(Vec::new()),
        });
        map.insert(id, Arc::clone(&s));
        drop(map);
        self.save();
        Ok((s, true))
    }

    fn lease_expiry(&self, at: i64) -> i64 {
        at.saturating_add(i64::try_from(self.ttl.as_secs()).unwrap_or(i64::MAX))
    }

    /// Renews `s`'s lease.
    pub(crate) fn touch(&self, s: &Session) {
        s.expires_at
            .store(self.lease_expiry(now()), Ordering::Relaxed);
    }

    /// Renews the lease of the session whose traffic tag is `tag` (proxied traffic).
    pub(crate) fn touch_tag(&self, tag: &str) -> bool {
        let Some(id) = tag.strip_prefix("agent-") else {
            return false;
        };
        let s = self.lock().get(id).cloned();
        match s {
            Some(s) => {
                self.touch(&s);
                true
            }
            None => false,
        }
    }

    pub(crate) fn close(&self, r: &str) -> Option<Arc<Session>> {
        let s = {
            let mut map = self.lock();
            let s = resolve_in(&map, r)?;
            map.remove(&s.id);
            s
        };
        self.save();
        Some(s)
    }

    /// Live sessions, oldest first.
    pub(crate) fn live(&self) -> Vec<Arc<Session>> {
        let now = now();
        let mut v: Vec<_> = self
            .lock()
            .values()
            .filter(|s| s.expires_at() > now)
            .cloned()
            .collect();
        v.sort_by_key(|s| s.created_at);
        v
    }

    /// Removes and returns expired sessions.
    pub(crate) fn reap(&self) -> Vec<Arc<Session>> {
        let now = now();
        let mut map = self.lock();
        let dead: Vec<String> = map
            .values()
            .filter(|s| s.expires_at() <= now)
            .map(|s| s.id.clone())
            .collect();
        let out: Vec<_> = dead.iter().filter_map(|id| map.remove(id)).collect();
        drop(map);
        if !out.is_empty() {
            self.save();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("kaged-sess-{}-{}", std::process::id(), rand_hex(3)));
        std::fs::create_dir_all(&d).unwrap();
        d.join("sessions.json")
    }

    fn keyed(key: &str, reuse: bool) -> OpenReq {
        OpenReq {
            key: key.into(),
            reuse,
            ..OpenReq::default()
        }
    }

    #[test]
    fn reuse_false_opens_a_second_session_for_the_same_key() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let (a, _) = ss.open(keyed("k", true)).unwrap();
        a.settings
            .lock()
            .unwrap()
            .insert("persona".into(), "alice".into());
        let (b, created) = ss.open(keyed("k", false)).unwrap();
        assert!(created);
        assert_ne!(a.id, b.id, "the live session is not replaced");
        let a2 = ss.resolve(&a.handle()).expect("a is still live");
        assert_eq!(
            a2.settings
                .lock()
                .unwrap()
                .get("persona")
                .map(String::as_str),
            Some("alice")
        );
        assert_eq!(ss.live().len(), 2);
        let (again, created) = ss.open(keyed(" k ", true)).unwrap();
        assert!(!created);
        assert_eq!(again.id, a.id, "reuse finds the oldest session of the key");
    }

    #[test]
    fn concurrent_reuse_opens_share_one_session() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let results: Vec<(String, bool)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    s.spawn(|| {
                        let (sess, created) = ss.open(keyed("omp:race", true)).unwrap();
                        (sess.id.clone(), created)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            results.iter().all(|(id, _)| *id == results[0].0),
            "{results:?}"
        );
        assert_eq!(results.iter().filter(|(_, c)| *c).count(), 1);
        assert_eq!(ss.live().len(), 1);
    }

    #[test]
    fn concurrent_opens_persist_every_session() {
        let f = tmp();
        let ss = Sessions::load(f.clone(), Duration::from_secs(60));
        std::thread::scope(|s| {
            for t in 0..8 {
                let ss = &ss;
                s.spawn(move || {
                    for i in 0..16 {
                        ss.open(keyed(&format!("k-{t}-{i}"), false)).unwrap();
                    }
                });
            }
        });
        let reloaded = Sessions::load(f, Duration::from_secs(60));
        assert_eq!(reloaded.live().len(), 128);
    }

    #[test]
    fn key_reuse_children_and_persistence() {
        let f = tmp();
        let ss = Sessions::load(f.clone(), Duration::from_secs(60));
        let (a, created) = ss
            .open(OpenReq {
                key: "omp:123".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(created);
        let (a2, created) = ss
            .open(OpenReq {
                key: "omp:123".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(!created);
        assert_eq!(a.id, a2.id);
        assert_eq!(a.tag, format!("agent-{}", a.id));
        let (c, _) = ss
            .open(OpenReq {
                parent: a.handle(),
                scope: "all".into(),
                ..OpenReq::default()
            })
            .unwrap();
        assert_ne!(c.id, a.id);
        assert_eq!(c.parent, a.id);
        assert_eq!(c.scope_view(), kage_proxy::ScopeFilter::All);
        // A reloaded registry keeps ids and tags.
        let ss2 = Sessions::load(f, Duration::from_secs(60));
        assert_eq!(ss2.resolve("omp:123").unwrap().tag, a.tag);
        assert!(ss2.resolve(&c.handle()).is_some());
        assert!(ss2.touch_tag(&c.tag));
        // A handle whose session closed or expired is not recreated (it would lose its
        // parent, read-only flag and settings).
        let err = ss2
            .open(OpenReq {
                key: "kage://s/beef0001".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .err()
            .expect("a stale handle is refused");
        assert!(err.contains("closed or expired"), "{err}");
        ss2.close(&c.handle());
        assert!(
            ss2.open(OpenReq {
                key: c.handle(),
                reuse: true,
                ..OpenReq::default()
            })
            .is_err(),
            "a closed child is not reopened writable and unparented"
        );
    }

    #[test]
    fn read_only_parent_makes_a_read_only_child_without_reveal() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let (p, _) = ss
            .open(OpenReq {
                ro: true,
                ..OpenReq::default()
            })
            .expect("parent");
        p.settings
            .lock()
            .expect("settings")
            .insert("vault.reveal".to_owned(), "always".to_owned());
        assert!(!p.reveal_always(), "a read-only session never reveals");
        let (c, _) = ss
            .open(OpenReq {
                parent: p.id.clone(),
                ..OpenReq::default()
            })
            .expect("child");
        assert!(c.ro, "a child of a read-only session is read-only");
        assert!(!c.reveal_always());
        assert!(c.setting("vault.reveal").is_none());
    }

    #[test]
    fn read_only_open_cannot_reuse_a_writable_session() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        ss.open(OpenReq {
            key: "k".to_owned(),
            ..OpenReq::default()
        })
        .expect("writable");
        let res = ss.open(OpenReq {
            key: "k".to_owned(),
            ro: true,
            reuse: true,
            ..OpenReq::default()
        });
        let Err(err) = res else {
            panic!("a read-only open reused a writable session");
        };
        assert!(err.contains("cannot reuse"), "{err}");
    }

    #[test]
    fn reuse_under_a_read_only_parent_stays_read_only() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let (p, _) = ss
            .open(OpenReq {
                ro: true,
                ..OpenReq::default()
            })
            .expect("parent");
        ss.open(OpenReq {
            key: "w".to_owned(),
            ..OpenReq::default()
        })
        .expect("writable");
        let err = ss
            .open(OpenReq {
                key: "w".to_owned(),
                parent: p.handle(),
                reuse: true,
                ..OpenReq::default()
            })
            .map(drop)
            .expect_err("reused");
        assert!(err.contains("cannot reuse"), "{err}");
    }

    #[test]
    fn reuse_must_match_the_parent() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let (p, _) = ss.open(OpenReq::default()).expect("parent");
        ss.open(OpenReq {
            key: "k".to_owned(),
            ..OpenReq::default()
        })
        .expect("root");
        let err = ss
            .open(OpenReq {
                key: "k".to_owned(),
                parent: p.handle(),
                reuse: true,
                ..OpenReq::default()
            })
            .map(drop)
            .expect_err("reused");
        assert!(err.contains("not a child of"), "{err}");
    }

    #[test]
    fn expired_session_handle_error_includes_recovery_hint() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let err = ss
            .open(OpenReq {
                key: "kage://s/deadbeef".to_owned(),
                ..OpenReq::default()
            })
            .map(drop)
            .expect_err("expired handle refused");
        assert!(err.contains("closed or expired"), "{err}");
        assert!(
            err.contains(r#"unset KAGE_SESSION; eval "$(kage env)""#),
            "{err}"
        );
    }

    #[test]
    fn reuse_applies_scope_on_writable_and_refuses_change_on_ro() {
        let f = tmp();
        let ss = Sessions::load(f.clone(), Duration::from_secs(60));
        let (s, created) = ss.open(keyed("imp", true)).unwrap();
        assert!(created);
        assert_eq!(s.scope_view(), kage_proxy::ScopeFilter::In);

        // Invalid scope is rejected on reuse.
        assert!(
            ss.open(OpenReq {
                key: "imp".into(),
                scope: "bogus".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .is_err()
        );

        // Updating scope on reuse persists cleanly (and does not deadlock on save).
        let (s2, created) = ss
            .open(OpenReq {
                key: "imp".into(),
                scope: "all".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(!created);
        assert_eq!(s2.id, s.id);
        assert_eq!(s2.scope_view(), kage_proxy::ScopeFilter::All);
        let reloaded = Sessions::load(f, Duration::from_secs(60));
        assert_eq!(
            reloaded.resolve("imp").unwrap().scope_view(),
            kage_proxy::ScopeFilter::All
        );

        // Read-only session rejects scope change, allows matching scope.
        let (ro, _) = ss
            .open(OpenReq {
                key: "ro-k".into(),
                ro: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(
            ss.open(OpenReq {
                key: "ro-k".into(),
                ro: true,
                scope: "all".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .is_err()
        );
        let (ro2, created) = ss
            .open(OpenReq {
                key: "ro-k".into(),
                ro: true,
                scope: "in".into(),
                reuse: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(!created);
        assert_eq!(ro2.id, ro.id);
    }

    #[test]
    fn ro_view_on_ro_session_reuses_without_nesting_child() {
        let ss = Sessions::load(tmp(), Duration::from_secs(60));
        let (base, _) = ss
            .open(OpenReq {
                ro: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert_eq!(ss.live().len(), 1);
        let ro_key = format!("{}#ro", base.handle());

        let (reused, created) = ss
            .open(OpenReq {
                key: ro_key.clone(),
                ro: true,
                reuse: true,
                ..OpenReq::default()
            })
            .unwrap();
        assert!(!created);
        assert_eq!(reused.id, base.id);
        assert_eq!(ss.live().len(), 1, "no nested #ro child should be created");

        // Matching explicit scope also reuses directly.
        let (reused2, created2) = ss
            .open(OpenReq {
                key: ro_key,
                ro: true,
                reuse: true,
                scope: "in".into(),
                ..OpenReq::default()
            })
            .unwrap();
        assert!(!created2);
        assert_eq!(reused2.id, base.id);
        assert_eq!(ss.live().len(), 1);
    }

    #[test]
    fn extreme_ttl_saturates_without_overflow() {
        for secs in [i64::MAX as u64, u64::MAX] {
            let ss = Sessions::load(tmp(), Duration::from_secs(secs));
            let (s, _) = ss.open(keyed("huge", true)).unwrap();
            assert_eq!(s.expires_at(), i64::MAX);
            ss.touch(&s);
            assert_eq!(s.expires_at(), i64::MAX);
            assert_eq!(ss.live().len(), 1);
        }
    }
}
