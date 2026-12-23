//! The OAST manager: one persisted Interactsh session per project, probes per placeholder or
//! request, background polling, and hit ↔ exchange correlation by nonce.

use std::sync::Arc;

use std::net::SocketAddr;

use kage_oast::{
    Config as OastCfg, Endpoint, Interaction, PUBLIC_POOL, ResolveOverride, Session, SessionState,
    is_known_public_server,
};
use kage_scope::ScopeRules;
use kage_script::CallError;
use rusqlite::params;
use serde_json::{Value, json};

use crate::config::ConfigFile;
use crate::daemon::Cx;
use crate::state::{StateDb, db_err};
use crate::util::now;

/// Probes stay polled for this long after their creation.
pub(crate) const PROBE_TTL: i64 = 24 * 3600;

/// Vault label (kind `tool`) of the persisted session: it holds the session's private key.
const SAVED: &str = "oast.session";

/// A registered session, the server it is on, the token it used, and the addresses it dials
/// (pinned when vetted).
struct Live {
    server: String,
    token: Option<String>,
    s: Arc<Session>,
    addrs: Vec<SocketAddr>,
}

pub(crate) struct Oast {
    /// The registered session.
    session: tokio::sync::Mutex<Option<Live>>,
    state: Arc<StateDb>,
    config: Arc<ConfigFile>,
    vault: Arc<kage_vault::Vault>,
}

/// A stored hit.
#[derive(Debug, Clone)]
pub(crate) struct Hit {
    pub id: i64,
    pub nonce: String,
    pub protocol: String,
    pub remote: String,
    pub purpose: String,
    pub label: String,
    pub session: String,
    pub raw_request: String,
    pub smtp_from: String,
    pub exchange: String,
    pub threshold: String,
    /// When the hit was stored (`oast_hits.ts`).
    pub ts: i64,
    /// DNS query type (`A`, `AAAA`…); empty for other protocols.
    pub q_type: String,
    /// The whole queried subdomain.
    pub full_id: String,
    pub raw_response: String,
}

/// `s`, at most `n` characters, `…` marking a cut.
fn clip(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if out.len() < s.len() {
        out.push('…');
    }
    out
}

/// Characters `oast.get` returns of each raw side.
pub(crate) const HIT_RAW_MAX: usize = 1 << 20;

impl Hit {
    pub(crate) fn json(&self) -> Value {
        json!({
            "id": self.id,
            "probe": format!("kage://oast/{}", self.nonce),
            "protocol": self.protocol,
            "from": self.remote,
            "smtp_from": self.smtp_from,
            "q_type": if self.q_type.is_empty() { Value::Null } else { json!(self.q_type) },
            "full_id": self.full_id,
            "exchange": if self.exchange.is_empty() { Value::Null } else { json!(format!("kage://ex/{}", self.exchange)) },
            "raw": clip(&self.raw_request, 2048),
            "t": self.ts,
        })
    }

    /// [`Self::json`] with both raw sides, each up to [`HIT_RAW_MAX`] characters.
    pub(crate) fn full_json(&self) -> Value {
        let mut v = self.json();
        v["raw"] = json!(clip(&self.raw_request, HIT_RAW_MAX));
        v["raw_response"] = json!(clip(&self.raw_response, HIT_RAW_MAX));
        v
    }
}

fn oast_err(e: kage_oast::Error) -> CallError {
    CallError::runtime(format!("oast: {e}"))
}

/// The columns [`hit_row`] reads (`oast_hits h JOIN oast_probes p`).
const HIT_COLS: &str = "h.id,h.nonce,h.protocol,h.remote,p.purpose,p.label,p.session,h.raw_request,h.smtp_from,h.exchange,p.threshold,h.ts,h.q_type,h.full_id,h.raw_response";

fn hit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Hit> {
    Ok(Hit {
        id: r.get(0)?,
        nonce: r.get(1)?,
        protocol: r.get(2)?,
        remote: r.get(3)?,
        purpose: r.get(4)?,
        label: r.get(5)?,
        session: r.get(6)?,
        raw_request: r.get(7)?,
        smtp_from: r.get(8)?,
        exchange: r.get(9)?,
        threshold: r.get(10)?,
        ts: r.get(11)?,
        q_type: r.get(12)?,
        full_id: r.get(13)?,
        raw_response: r.get(14)?,
    })
}

/// Refuses a known public Interactsh server unless `oast.allow_public` (DR-2).
pub(crate) fn public_gate(host: &str, allow_public: bool) -> Result<(), CallError> {
    if is_known_public_server(host) && !allow_public {
        return Err(CallError::new(
            "oast_public",
            format!("{host} is a public Interactsh server: its operator sees every callback"),
            2,
        )
        .with_hint("self-host one, or set oast.allow_public=true"));
    }
    Ok(())
}

/// `cfg` resolved once and pinned to the addresses vetted under `rules` (DR-2 infrastructure):
/// every request of a session built from the result dials only those.
pub(crate) async fn vetted(
    cfg: &OastCfg,
    rules: Option<&ScopeRules>,
) -> Result<(OastCfg, Vec<SocketAddr>), CallError> {
    let ep = Endpoint::parse(&cfg.server).map_err(oast_err)?;
    let pin = crate::egress::infra_pin(rules, ep.base.as_str()).await?;
    let mut cfg = cfg.clone();
    cfg.resolve = vec![ResolveOverride {
        host: ep.host,
        addrs: pin.addrs.clone(),
    }];
    Ok((cfg, pin.addrs))
}

impl Oast {
    pub(crate) fn new(
        state: Arc<StateDb>,
        config: Arc<ConfigFile>,
        vault: Arc<kage_vault::Vault>,
    ) -> Self {
        Self {
            session: tokio::sync::Mutex::new(None),
            state,
            config,
            vault,
        }
    }

    /// The servers to use, in order. A configured `oast.server` (self-hosted, preferred) is
    /// used exclusively, with the token. Without one, `oast.allow_public` opts in to the public
    /// pool, never sent the token (it belongs to a self-hosted server). DR-2.
    fn candidates(&self, token: Option<String>) -> Result<Vec<OastCfg>, CallError> {
        let c = self.config.get().oast;
        if !c.server.trim().is_empty() {
            let ep = Endpoint::parse(&c.server).map_err(oast_err)?;
            public_gate(&ep.host, c.allow_public)?;
            let mut cfg = OastCfg::new(c.server);
            cfg.token = token;
            return Ok(vec![cfg]);
        }
        if c.allow_public {
            return Ok(PUBLIC_POOL.iter().map(|h| OastCfg::new(*h)).collect());
        }
        Err(CallError::new("oast_unconfigured", "no Interactsh server configured", 2)
            .with_hint(format!(
                "set oast.server to a self-hosted Interactsh (preferred), or opt in to the public pool ({}) with oast.allow_public=true; token: config.set oast.token TOKEN layer=global (Settings → Collaborator)",
                PUBLIC_POOL.join(", ")
            )))
    }

    /// The servers a cached or saved session may still be used on.
    fn valid_servers(&self) -> Vec<String> {
        self.candidates(None)
            .map(|cs| cs.into_iter().map(|c| c.server).collect())
            .unwrap_or_default()
    }

    /// The saved session: `(server, state)`. A session left in `state.sqlite` by an older kaged
    /// moves to the vault first.
    async fn load_saved(&self) -> Option<(String, SessionState)> {
        let (vault, state) = (Arc::clone(&self.vault), Arc::clone(&self.state));
        tokio::task::spawn_blocking(move || {
            let raw = match vault.secret_get(None, Some("tool"), SAVED) {
                Ok((_, bytes)) => String::from_utf8(bytes).ok()?,
                Err(_) => {
                    let old = state.kv_get(SAVED)?;
                    let server = serde_json::from_str::<Value>(&old).ok()?["server"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    vault
                        .secret_set(
                            None,
                            "tool",
                            SAVED,
                            old.as_bytes(),
                            &json!({"server": server}),
                        )
                        .ok()?;
                    state.kv_del(SAVED).ok()?;
                    old
                }
            };
            let v: Value = serde_json::from_str(&raw).ok()?;
            let st = SessionState {
                correlation_id: v["correlation_id"].as_str()?.to_owned(),
                secret_key: v["secret_key"].as_str()?.to_owned(),
                private_key_der: hex::decode(v["private_key_der"].as_str()?).ok()?,
                nonce_len: v["nonce_len"].as_u64().unwrap_or(13) as usize,
            };
            Some((v["server"].as_str()?.to_owned(), st))
        })
        .await
        .ok()
        .flatten()
    }

    /// Persists the session in the vault (its private key never lands in `state.sqlite`).
    async fn save(&self, server: &str, s: &Session) {
        let Ok(st) = s.state() else { return };
        let raw = json!({"server": server, "correlation_id": st.correlation_id, "secret_key": st.secret_key, "private_key_der": hex::encode(&st.private_key_der), "nonce_len": st.nonce_len}).to_string();
        let vault = Arc::clone(&self.vault);
        let meta = json!({"server": server});
        let res = tokio::task::spawn_blocking(move || {
            vault.secret_set(None, "tool", SAVED, raw.as_bytes(), &meta)
        })
        .await;
        if !matches!(res, Ok(Ok(_))) {
            tracing::warn!("oast: the session could not be saved; it will not survive a restart");
        }
    }

    /// Restores the saved session when its server is still a candidate: vetted and pinned
    /// under `rules` before it says anything to the server.
    async fn restore(
        &self,
        cands: &[OastCfg],
        rules: Option<&ScopeRules>,
    ) -> Result<Option<Live>, CallError> {
        let Some((server, st)) = self.load_saved().await else {
            return Ok(None);
        };
        let Some(cfg) = cands.iter().find(|c| c.server == server) else {
            return Ok(None);
        };
        let (pinned, addrs) = vetted(cfg, rules).await?;
        let Ok(s) = Session::restore(&pinned, st) else {
            return Ok(None);
        };
        // The server may have forgotten us (restart, expiry): register again. A 400
        // already-registered answer means the session is still alive.
        match s.register_again().await {
            Ok(()) | Err(kage_oast::Error::AlreadyRegistered) => {}
            Err(e) => return Err(oast_err(e)),
        }
        Ok(Some(Live {
            server,
            token: cfg.token.clone(),
            s: Arc::new(s),
            addrs,
        }))
    }

    /// The registered session: the cached one, else the saved one, else a new registration
    /// on the first candidate that accepts. With `rules` (enforced egress), every server is
    /// vetted as infrastructure first (DR-2) and dialed only at the vetted addresses: a refused
    /// candidate is skipped; a refused cached server is an error.
    pub(crate) async fn session(
        &self,
        token: Option<String>,
        rules: Option<&ScopeRules>,
    ) -> Result<Arc<Session>, CallError> {
        let cands = self.candidates(token)?;
        let mut g = self.session.lock().await;
        if let Some(l) = g.as_ref() {
            if cands
                .iter()
                .any(|c| c.server == l.server && c.token == l.token)
            {
                if let Some(r) = rules {
                    crate::egress::infra_addrs_ok(r, &l.s.endpoint().host, &l.addrs)?;
                }
                return Ok(Arc::clone(&l.s));
            }
            // The configuration or token moved on (e.g. a self-hosted server replaced the pool,
            // or `oast.token` was updated).
            *g = None;
        }
        if let Ok(Some(l)) = self.restore(&cands, rules).await {
            let s = Arc::clone(&l.s);
            *g = Some(l);
            return Ok(s);
        }
        let single = cands.len() == 1;
        let mut last: Option<CallError> = None;
        for cfg in &cands {
            let (pinned, addrs) = match vetted(cfg, rules).await {
                Ok(v) => v,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            };
            match Session::register(&pinned).await {
                Ok(s) => {
                    self.save(&cfg.server, &s).await;
                    let s = Arc::new(s);
                    *g = Some(Live {
                        server: cfg.server.clone(),
                        token: cfg.token.clone(),
                        s: Arc::clone(&s),
                        addrs,
                    });
                    return Ok(s);
                }
                Err(e) => last = Some(oast_err(e)),
            }
        }
        let last = last.unwrap_or_else(|| CallError::runtime("oast: no server to try"));
        if single {
            return Err(last);
        }
        Err(CallError::runtime(format!(
            "oast: no server accepted registration: {}",
            last.message
        )))
    }

    /// Restores the saved session without registering a new one (the poll loop after a
    /// restart), vetted under `rules`; `false` when nothing valid is saved.
    pub(crate) async fn resume(
        &self,
        token: Option<String>,
        rules: Option<&ScopeRules>,
    ) -> Result<bool, CallError> {
        let cands = self.candidates(token)?;
        let mut g = self.session.lock().await;
        if g.as_ref().is_some_and(|l| {
            cands
                .iter()
                .any(|c| c.server == l.server && c.token == l.token)
        }) {
            return Ok(true);
        }
        *g = None;
        let Some(l) = self.restore(&cands, rules).await? else {
            return Ok(false);
        };
        *g = Some(l);
        Ok(true)
    }

    /// Whether a session is registered (polling needs one).
    pub(crate) async fn active(&self) -> bool {
        self.session.lock().await.is_some()
    }

    /// A new probe for `cx`'s session; `purpose` is `probe` or `mail`.
    pub(crate) async fn probe(
        &self,
        cx: &Cx,
        label: &str,
        purpose: &str,
        token: Option<String>,
    ) -> Result<(String, String), CallError> {
        let s = self
            .session(token, crate::egress::enforced_rules(cx).as_ref())
            .await?;
        let threshold = cx
            .scan_threshold
            .map(kage_scan::Confidence::as_str)
            .unwrap_or("");
        self.record_probe(&s, label, &cx.s.id, purpose, threshold)
    }

    fn record_probe(
        &self,
        s: &Session,
        label: &str,
        session: &str,
        purpose: &str,
        threshold: &str,
    ) -> Result<(String, String), CallError> {
        let p = s.next_probe().map_err(oast_err)?;
        self.state
            .conn()
            .execute(
                "INSERT INTO oast_probes(nonce,domain,label,session,purpose,created,threshold) VALUES(?,?,?,?,?,?,?)",
                params![p.nonce, p.domain, label, session, purpose, now(), threshold],
            )
            .map_err(db_err)?;
        Ok((p.nonce, p.domain))
    }

    /// Whether any probe is still live.
    pub(crate) fn live_probes(&self) -> bool {
        self.state
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM oast_probes WHERE created>?",
                params![now() - PROBE_TTL],
                |r| r.get::<_, i64>(0),
            )
            .is_ok_and(|n| n > 0)
    }

    /// Polls the server once and stores new hits; `correlate(nonce)` finds the exchange that
    /// carried a nonce. With `rules`, the session's pinned addresses are checked first.
    pub(crate) async fn poll(
        &self,
        rules: Option<&ScopeRules>,
        correlate: impl Fn(&str) -> String,
    ) -> Result<Vec<Hit>, CallError> {
        let s = {
            let mut g = self.session.lock().await;
            match g.as_ref() {
                Some(l) if self.valid_servers().contains(&l.server) => {
                    if let Some(r) = rules {
                        crate::egress::infra_addrs_ok(r, &l.s.endpoint().host, &l.addrs)?;
                    }
                    Arc::clone(&l.s)
                }
                // A session on a server the configuration no longer names is dropped.
                Some(_) => {
                    *g = None;
                    return Ok(Vec::new());
                }
                None => return Ok(Vec::new()),
            }
        };
        let batch = match s.poll().await {
            Ok(b) => b,
            Err(kage_oast::Error::Status { status: 400, .. }) => {
                // The server lost the registration (restart, expiry): register the same ids
                // again, as `kage oast listen` does, then poll once more.
                match s.register_again().await {
                    Ok(()) => match s.poll().await {
                        Ok(b) => b,
                        Err(e) => return Err(oast_err(e)),
                    },
                    Err(e) => return Err(oast_err(e)),
                }
            }
            Err(e) => {
                // Evict the cached session on transport failure, auth rejection, or server 5xx
                // so the next call re-resolves, picks up a rotated token, or fails over.
                if matches!(
                    e,
                    kage_oast::Error::Http(_)
                        | kage_oast::Error::Unauthorized
                        | kage_oast::Error::Status {
                            status: 500..=599,
                            ..
                        }
                ) {
                    let mut g = self.session.lock().await;
                    if g.as_ref().is_some_and(|l| Arc::ptr_eq(&l.s, &s)) {
                        *g = None;
                    }
                }
                return Err(oast_err(e));
            }
        };
        let mut out = Vec::new();
        for i in batch.interactions {
            if let Some(h) = self.store(&i, &correlate)? {
                out.push(h);
            }
        }
        Ok(out)
    }

    fn store(
        &self,
        i: &Interaction,
        correlate: &impl Fn(&str) -> String,
    ) -> Result<Option<Hit>, CallError> {
        let Some(nonce) = i.nonce.as_deref() else {
            return Ok(None);
        };
        let nonce = nonce.to_ascii_lowercase();
        let c = self.state.conn();
        let probe: Option<(String, String, String, String)> = c
            .query_row(
                "SELECT label,session,purpose,threshold FROM oast_probes WHERE nonce=?",
                params![nonce],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        let Some((label, session, purpose, threshold)) = probe else {
            return Ok(None);
        };
        drop(c);
        let exchange = if purpose == "probe" {
            correlate(&nonce)
        } else {
            String::new()
        };
        let c = self.state.conn();
        let ts = now();
        c.execute(
            "INSERT INTO oast_hits(nonce,protocol,remote,q_type,full_id,raw_request,raw_response,smtp_from,ts,exchange) VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![nonce, i.protocol, i.remote_address, i.q_type, i.full_id, i.raw_request, i.raw_response, i.smtp_from, ts, exchange],
        )
        .map_err(db_err)?;
        Ok(Some(Hit {
            id: c.last_insert_rowid(),
            nonce,
            protocol: i.protocol.clone(),
            remote: i.remote_address.clone(),
            purpose,
            label,
            session,
            raw_request: i.raw_request.clone(),
            smtp_from: i.smtp_from.clone(),
            exchange,
            threshold,
            ts,
            q_type: i.q_type.clone(),
            full_id: i.full_id.clone(),
            raw_response: i.raw_response.clone(),
        }))
    }

    /// Stored hits of `purpose` probes, of `nonce` (or every probe), with id > `after`. The
    /// purpose filters before the limit: other probes' hits never fill a page.
    pub(crate) fn hits(
        &self,
        nonce: Option<&str>,
        purpose: &str,
        after: i64,
        limit: usize,
    ) -> Result<Vec<Hit>, CallError> {
        let c = self.state.conn();
        let mut stmt = c
            .prepare(&format!(
                "SELECT {HIT_COLS} FROM oast_hits h JOIN oast_probes p ON p.nonce=h.nonce WHERE (?1 IS NULL OR h.nonce=?1) AND p.purpose=?4 AND h.id>?2 ORDER BY h.id LIMIT ?3"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![nonce, after, limit as i64, purpose], hit_row)
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
    }

    /// The stored hit `id` (any probe purpose).
    pub(crate) fn hit(&self, id: i64) -> Result<Option<Hit>, CallError> {
        let c = self.state.conn();
        match c.query_row(
            &format!("SELECT {HIT_COLS} FROM oast_hits h JOIN oast_probes p ON p.nonce=h.nonce WHERE h.id=?1"),
            params![id],
            hit_row,
        ) {
            Ok(h) => Ok(Some(h)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(db_err(e)),
        }
    }

    /// Probes, newest first: `(nonce, domain, label, session, purpose, created, hits)`.
    pub(crate) fn probes(&self, limit: usize) -> Result<Vec<Value>, CallError> {
        let c = self.state.conn();
        let mut stmt = c
            .prepare("SELECT p.nonce,p.domain,p.label,p.session,p.purpose,p.created,(SELECT COUNT(*) FROM oast_hits h WHERE h.nonce=p.nonce) FROM oast_probes p ORDER BY p.created DESC LIMIT ?")
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(json!({
                    "probe": format!("kage://oast/{}", r.get::<_, String>(0)?),
                    "domain": r.get::<_, String>(1)?,
                    "label": r.get::<_, String>(2)?,
                    "session": r.get::<_, String>(3)?,
                    "purpose": r.get::<_, String>(4)?,
                    "t": r.get::<_, i64>(5)?,
                    "hits": r.get::<_, i64>(6)?,
                }))
            })
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use kage_oast::mock::MockServer;

    use super::*;

    struct Fixture {
        dir: std::path::PathBuf,
        state: Arc<StateDb>,
        config: Arc<ConfigFile>,
        vault: Arc<kage_vault::Vault>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("kage-oast-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            Self {
                state: Arc::new(StateDb::open(&dir.join("state.sqlite")).expect("state")),
                config: Arc::new(ConfigFile::load(dir.join("kage.toml"), None)),
                vault: Arc::new(kage_vault::Vault::open(&dir.join("_vault")).expect("vault")),
                dir,
            }
        }

        fn oast(&self) -> Oast {
            Oast::new(
                Arc::clone(&self.state),
                Arc::clone(&self.config),
                Arc::clone(&self.vault),
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn a_restarted_daemon_resumes_and_receives_hits() {
        let mock = MockServer::start(None).await.expect("mock");
        let f = Fixture::new("resume");
        f.config.set("oast.server", &mock.url()).expect("server");
        let (nonce, domain) = {
            let o = f.oast();
            let s = o.session(None, None).await.expect("register");
            o.record_probe(&s, "l", "sess", "probe", "").expect("probe")
        };
        assert!(
            f.state.kv_get(SAVED).is_none(),
            "the key is kept in the vault only"
        );

        let o = f.oast();
        assert!(!o.active().await);
        assert!(
            o.resume(None, None).await.expect("resume"),
            "the saved session resumes"
        );
        let unique = domain.split('.').next().expect("label");
        assert!(
            mock.push_interaction(unique, "dns", ""),
            "the mock knows the session"
        );
        let hits = o.poll(None, |_| String::new()).await.expect("poll");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].nonce, nonce);
        assert!(hits[0].ts > 0);
        let stored = o.hits(Some(&nonce), "probe", 0, 10).expect("hits");
        assert_eq!(stored[0].ts, hits[0].ts, "the stored time reads back");
        assert_eq!(stored[0].json()["t"], json!(hits[0].ts));

        // Another server: the session on the old one is dropped.
        f.config
            .set("oast.server", "http://127.0.0.1:9")
            .expect("server");
        assert!(
            o.poll(None, |_| String::new())
                .await
                .expect("poll")
                .is_empty()
        );
        assert!(!o.active().await);
    }

    #[test]
    fn hits_filter_purpose_before_the_limit() {
        let f = Fixture::new("purpose");
        let o = f.oast();
        {
            let c = f.state.conn();
            for (nonce, purpose) in [("m", "mail"), ("p", "probe")] {
                c.execute(
                    "INSERT INTO oast_probes(nonce,domain,purpose,created) VALUES(?,?,?,1)",
                    params![nonce, format!("{nonce}.oast.test"), purpose],
                )
                .expect("probe");
            }
            for nonce in ["m", "m", "m", "p"] {
                c.execute(
                    "INSERT INTO oast_hits(nonce,protocol,ts) VALUES(?,'dns',1)",
                    params![nonce],
                )
                .expect("hit");
            }
        }
        let probes = o.hits(None, "probe", 0, 2).expect("hits");
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].nonce, "p");
        assert_eq!(o.hits(None, "mail", 0, 2).expect("hits").len(), 2);
    }

    #[test]
    fn a_hit_reads_back_whole_with_its_dns_fields() {
        let f = Fixture::new("hit");
        let o = f.oast();
        let long = "x".repeat(3000);
        let id = {
            let c = f.state.conn();
            c.execute(
                "INSERT INTO oast_probes(nonce,domain,purpose,created) VALUES('n','n.oast.test','probe',1)",
                [],
            )
            .expect("probe");
            c.execute(
                "INSERT INTO oast_hits(nonce,protocol,q_type,full_id,raw_request,raw_response,ts) VALUES('n','dns','AAAA','abc.n',?1,'answer',1)",
                params![long],
            )
            .expect("hit");
            c.last_insert_rowid()
        };
        let h = o.hit(id).expect("read").expect("stored");
        let short = h.json();
        assert_eq!(
            (short["q_type"].as_str(), short["full_id"].as_str()),
            (Some("AAAA"), Some("abc.n"))
        );
        assert_eq!(
            short["raw"].as_str().map(|r| r.chars().count()),
            Some(2049),
            "clipped with …"
        );
        let full = h.full_json();
        assert_eq!(full["raw"].as_str().map(str::len), Some(3000));
        assert_eq!(full["raw_response"], "answer");
        assert!(o.hit(id + 1).expect("read").is_none());
    }

    #[tokio::test]
    async fn a_session_left_in_state_moves_to_the_vault() {
        let mock = MockServer::start(None).await.expect("mock");
        let f = Fixture::new("migrate");
        f.config.set("oast.server", &mock.url()).expect("server");
        let s = Session::register(&OastCfg::new(mock.url()))
            .await
            .expect("register");
        let st = s.state().expect("state");
        f.state
            .kv_set(
                SAVED,
                &json!({"server": mock.url(), "correlation_id": st.correlation_id, "secret_key": st.secret_key, "private_key_der": hex::encode(&st.private_key_der)}).to_string(),
            )
            .expect("kv");
        let o = f.oast();
        assert!(o.resume(None, None).await.expect("resume"));
        assert!(f.state.kv_get(SAVED).is_none());
        assert!(f.vault.secret_get(None, Some("tool"), SAVED).is_ok());
    }

    #[tokio::test]
    async fn resume_is_vetted_before_register() {
        let mock = MockServer::start(None).await.expect("mock");
        let f = Fixture::new("vetted");
        f.config.set("oast.server", &mock.url()).expect("server");
        f.oast().session(None, None).await.expect("register");
        let r = ScopeRules::parse(&kage_scope::ScopeFile {
            include: vec!["*.example.test".to_owned()],
            ..kage_scope::ScopeFile::default()
        })
        .expect("rules");
        let o = f.oast();
        assert_eq!(
            o.resume(None, Some(&r)).await.expect_err("refused").code,
            "scope_blocked"
        );
        assert!(!o.active().await);
        assert_eq!(
            o.session(None, Some(&r)).await.expect_err("refused").code,
            "scope_blocked"
        );
    }

    #[test]
    fn candidates_prefer_the_configured_server() {
        let f = Fixture::new("cands");
        let o = f.oast();
        let err = o.candidates(None).map(drop).expect_err("unconfigured");
        assert_eq!(err.code, "oast_unconfigured");
        assert!(err.hint.contains("oast.pro"), "{}", err.hint);

        f.config.set("oast.allow_public", "true").expect("opt in");
        let pool = o.candidates(Some("tok".into())).expect("pool");
        assert_eq!(pool.len(), 6);
        assert_eq!(pool[0].server, "oast.pro");
        assert!(
            pool.iter().all(|c| c.token.is_none()),
            "no token to the public pool"
        );

        f.config
            .set("oast.server", "oast.example.com")
            .expect("server");
        let one = o.candidates(Some("tok".into())).expect("self-hosted");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].server, "oast.example.com");
        assert_eq!(one[0].token.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn restore_propagates_register_error_and_does_not_cache_dead_server() {
        let mock = MockServer::start(None).await.expect("mock");
        let f = Fixture::new("dead-restore");
        f.config.set("oast.server", &mock.url()).expect("server");
        f.oast().session(None, None).await.expect("register");
        drop(mock);

        let o = f.oast();
        assert!(o.resume(None, None).await.is_err());
        assert!(!o.active().await, "unreachable server must not be cached");
        assert!(o.session(None, None).await.is_err());
        assert!(!o.active().await);
    }

    #[tokio::test]
    async fn session_invalidates_cache_when_token_changes() {
        let mock = MockServer::start(Some("tok1")).await.expect("mock");
        let f = Fixture::new("token-rotate");
        f.config.set("oast.server", &mock.url()).expect("server");
        let o = f.oast();
        o.session(Some("tok1".into()), None)
            .await
            .expect("register with tok1");
        let after_first = mock.request_count();
        // Same token reuses cached session without hitting the server.
        o.session(Some("tok1".into()), None)
            .await
            .expect("reuse with tok1");
        assert_eq!(mock.request_count(), after_first);
        // Different token invalidates cached session and contacts server (which rejects tok2).
        assert!(o.session(Some("tok2".into()), None).await.is_err());
        assert!(mock.request_count() > after_first);
        assert!(!o.active().await);
    }

    #[tokio::test]
    async fn poll_evicts_session_on_unauthorized_and_server_5xx() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (name, poll_status) in [
            ("401", "401 Unauthorized"),
            ("503", "503 Service Unavailable"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                for resp in [
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                        .to_owned(),
                    format!(
                        "HTTP/1.1 {poll_status}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    ),
                ] {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            });

            let f = Fixture::new(&format!("evict-{name}"));
            f.config
                .set("oast.server", &format!("http://{addr}"))
                .expect("server");
            let o = f.oast();
            o.session(None, None).await.expect("register");
            assert!(o.active().await);
            assert!(o.poll(None, |_| String::new()).await.is_err());
            assert!(
                !o.active().await,
                "poll HTTP {name} must evict cached session"
            );
            server.abort();
        }
    }
}
