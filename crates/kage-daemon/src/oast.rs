//! The OAST manager: one persisted Interactsh session per project, probes per placeholder or
//! request, background polling, and hit ↔ exchange correlation by nonce.

use std::sync::Arc;

use std::net::SocketAddr;

use kage_oast::{
    Config as OastCfg, Endpoint, HostedFile, IdLengths, Interaction, PUBLIC_POOL, PollBatch, Probe,
    ResolveOverride, ServerCheck, Session, SessionState, Source, UploadFile, check_server,
    detect_lengths, is_known_public_server,
};
use kage_scope::ScopeRules;
use kage_script::CallError;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::ConfigFile;
use crate::daemon::{Cx, Daemon};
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
    /// New probes use it.
    s: Arc<Session>,
    /// The sessions before it, oldest first. A server takes a few hosted files per session:
    /// these are full, serve theirs and are polled on.
    full: Vec<Arc<Session>>,
    /// Of the clients of all of them.
    addrs: Vec<SocketAddr>,
}

/// Most sessions on the server at once.
const MAX_SESSIONS: usize = 20;

pub(crate) struct Oast {
    /// The registered session.
    session: tokio::sync::Mutex<Option<Live>>,
    state: Arc<StateDb>,
    config: Arc<ConfigFile>,
    vault: Arc<kage_vault::Vault>,
    /// A note for the next caller that can emit an event (id lengths not measured).
    notice: std::sync::Mutex<Option<String>>,
    /// Interactions that could not be stored; the next poll tries again.
    unstored: std::sync::Mutex<Vec<Interaction>>,
}

/// Most memory for interactions that cannot be stored.
const MAX_UNSTORED: usize = 64 << 20;

/// A row of `oast_probes`.
struct ProbeRow {
    label: String,
    session: String,
    purpose: String,
    threshold: String,
    domain: String,
    short: bool,
}

impl ProbeRow {
    /// What a request that carried the probe contains. The few characters of a short probe
    /// appear in cookies and encoded bodies too: only its host or its path tells.
    fn carried_as(&self, nonce: &str) -> Vec<String> {
        let (id, base) = self.domain.split_once('.').unwrap_or((&self.domain, ""));
        if self.short {
            vec![self.domain.clone(), format!("{base}/{nonce}")]
        } else {
            vec![id.to_owned()]
        }
    }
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
    /// Which poll bucket it came from: `session`, `shared` or `wildcard`.
    pub source: String,
}

/// Counts of entries that produced no hit of a probe, accumulated across polls.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct Lost {
    #[serde(default)]
    skipped: u64,
    #[serde(default)]
    foreign: u64,
    #[serde(default)]
    backlog: u64,
    #[serde(default)]
    wildcard: u64,
    #[serde(default)]
    orphaned: u64,
    #[serde(default)]
    dropped: u64,
}

impl Lost {
    fn add(self, other: Self) -> Self {
        Self {
            skipped: self.skipped + other.skipped,
            foreign: self.foreign + other.foreign,
            backlog: self.backlog + other.backlog,
            wildcard: self.wildcard + other.wildcard,
            orphaned: self.orphaned + other.orphaned,
            dropped: self.dropped + other.dropped,
        }
    }

    pub(crate) fn json(self) -> Value {
        json!({
            "skipped": self.skipped,
            "foreign": self.foreign,
            "backlog": self.backlog,
            "wildcard_unattributed": self.wildcard,
            "orphaned": self.orphaned,
            "unattributed_dropped": self.dropped,
        })
    }
}

/// What one poll produced: hits of probes plus the stored unattributed count and lost
/// counters.
pub(crate) struct Polled {
    pub hits: Vec<Hit>,
    /// Unattributed shared hits that arrived in this poll.
    pub shared_new: Vec<Hit>,
    /// Unattributed shared hits kept now (at most 1000).
    pub unattributed: usize,
    pub lost: Lost,
}

fn empty_polled() -> Polled {
    Polled {
        hits: Vec::new(),
        shared_new: Vec::new(),
        unattributed: 0,
        lost: Lost::default(),
    }
}

/// Where a stored interaction went.
enum Stored {
    Hit(Hit),
    /// A shared hit of no probe, kept apart, with how many older ones were dropped.
    Unattributed(Hit, u64),
    /// A wildcard entry of no probe; only counted.
    WildcardOnly,
    Orphan,
}

fn source_str(source: Source) -> &'static str {
    match source {
        Source::Session => "session",
        Source::Shared => "shared",
        Source::Wildcard => "wildcard",
    }
}

/// What a new probe row records.
#[derive(Clone, Copy)]
struct ProbeSpec<'a> {
    label: &'a str,
    session: &'a str,
    purpose: &'a str,
    threshold: &'a str,
    domain: Option<&'a str>,
    short: bool,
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
            "source": self.source,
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

/// Polls `s`. When the server lost the registration (restart, expiry), registers the same ids
/// again first, as `kage oast listen` does.
async fn poll_registered(s: &Session) -> Result<PollBatch, kage_oast::Error> {
    match s.poll().await {
        Err(kage_oast::Error::Status { status: 400, .. }) => {
            s.register_again().await?;
            s.poll().await
        }
        polled => polled,
    }
}

/// A session as the vault keeps it.
fn state_to_save(s: &Session) -> Option<Value> {
    let st = s.state().ok()?;
    Some(json!({
        "correlation_id": st.correlation_id,
        "secret_key": st.secret_key,
        "private_key_der": hex::encode(&st.private_key_der),
        "nonce_len": st.nonce_len,
    }))
}

fn saved_state(v: &Value) -> Option<SessionState> {
    Some(SessionState {
        correlation_id: v["correlation_id"].as_str()?.to_owned(),
        secret_key: v["secret_key"].as_str()?.to_owned(),
        private_key_der: hex::decode(v["private_key_der"].as_str()?).ok()?,
        nonce_len: v["nonce_len"].as_u64().unwrap_or(13) as usize,
    })
}

/// The columns [`hit_row`] reads (`oast_hits h LEFT JOIN oast_probes p`).
const HIT_COLS: &str = "h.id,h.nonce,h.protocol,h.remote,COALESCE(p.purpose,''),COALESCE(p.label,''),COALESCE(p.session,''),h.raw_request,h.smtp_from,h.exchange,COALESCE(p.threshold,''),h.ts,h.q_type,h.full_id,h.raw_response,h.source";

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
        source: r.get(15)?,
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

/// Checks configured id lengths; an error names what is allowed.
pub(crate) fn validate_lengths(correlation: usize, nonce: usize) -> Result<(), CallError> {
    IdLengths::new(correlation, nonce).map(drop).map_err(|e| {
        CallError::usage(format!(
            "{e}; set oast.id_length and oast.nonce_length with each length at least 3 and together at most 63"
        ))
    })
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
            notice: std::sync::Mutex::new(None),
            unstored: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The configured lengths, when both keys are set; validates hand-edited files too.
    fn explicit_lengths(
        &self,
        c: &crate::config::OastConfig,
    ) -> Result<Option<IdLengths>, CallError> {
        if (c.id_length == 0) != (c.nonce_length == 0) {
            return Err(CallError::usage(
                "set both oast.id_length and oast.nonce_length, or neither (0 and 0) to measure the server",
            ));
        }
        if c.id_length == 0 {
            return Ok(None);
        }
        validate_lengths(c.id_length, c.nonce_length)?;
        IdLengths::new(c.id_length, c.nonce_length)
            .map(Some)
            .map_err(oast_err)
    }

    /// Lengths measured earlier for `server`, kept per server.
    fn cached_lengths(&self, server: &str) -> Option<IdLengths> {
        let raw = self.state.kv_get(&format!("oast.lengths:{server}"))?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        let lengths = IdLengths::new(
            v["correlation"].as_u64()? as usize,
            v["nonce"].as_u64()? as usize,
        )
        .ok()?;
        Some(lengths)
    }

    fn save_cached_lengths(&self, server: &str, lengths: IdLengths) {
        let raw = json!({"correlation": lengths.correlation, "nonce": lengths.nonce}).to_string();
        if let Err(e) = self.state.kv_set(&format!("oast.lengths:{server}"), &raw) {
            tracing::warn!(
                "oast: could not keep the measured id lengths: {}",
                e.message
            );
        }
    }

    /// Lengths known without a request: the configured keys, else the per-server cache.
    fn known_lengths(
        &self,
        c: &crate::config::OastConfig,
        server: &str,
    ) -> Result<Option<IdLengths>, CallError> {
        Ok(self
            .explicit_lengths(c)?
            .or_else(|| self.cached_lengths(server)))
    }

    /// Lengths for a new registration: configured, cached, measured once, else the defaults
    /// with a note naming the two keys to set.
    async fn resolve_lengths(&self, cfg: &mut OastCfg) -> Result<Option<String>, CallError> {
        let c = self.config.get().oast;
        if self.explicit_lengths(&c)?.is_some() {
            return Ok(None);
        }
        if let Some(l) = self.cached_lengths(&cfg.server) {
            cfg.lengths = l;
            return Ok(None);
        }
        if is_known_public_server(&Endpoint::parse(&cfg.server).map_err(oast_err)?.host) {
            cfg.lengths = IdLengths::default();
            return Ok(None);
        }
        match detect_lengths(cfg).await {
            Ok(l) => {
                self.save_cached_lengths(&cfg.server, l);
                cfg.lengths = l;
                Ok(None)
            }
            Err(e) => {
                let l = IdLengths::default();
                cfg.lengths = l;
                Ok(Some(format!(
                    "oast: could not measure the id lengths of {}: {e}; using the defaults {}/{} — set oast.id_length and oast.nonce_length if the server uses other lengths",
                    cfg.server, l.correlation, l.nonce
                )))
            }
        }
    }

    fn set_notice(&self, msg: String) {
        let mut g = self.notice.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(msg);
        }
    }

    /// Takes the pending note for a caller that can emit an event.
    pub(crate) fn take_notice(&self) -> Option<String> {
        self.notice.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Emits a pending note (id lengths not measured) as an `oast` event.
    pub(crate) fn flush_notice(&self, d: &Daemon, session: &str) {
        if let Some(msg) = self.take_notice() {
            d.events.emit(
                "oast",
                session,
                &msg,
                json!({"warning": "oast_lengths", "keys": ["oast.id_length", "oast.nonce_length"]}),
            );
        }
    }

    /// The domains payloads can use, from the current settings.
    pub(crate) fn domains(&self) -> Vec<String> {
        let c = self.config.get().oast;
        let mut out = Vec::new();
        if !c.server.trim().is_empty()
            && let Ok(ep) = Endpoint::parse(&c.server)
        {
            out.push(ep.host);
        }
        for raw in &c.domains {
            let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if !d.is_empty() && !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }

    /// The servers to use, in order. A configured `oast.server` (self-hosted, preferred) is
    /// used exclusively, with the token. Without one, `oast.allow_public` opts in to the public
    /// pool, never sent the token (it belongs to a self-hosted server). DR-2.
    fn candidates(&self, token: Option<String>) -> Result<Vec<OastCfg>, CallError> {
        let c = self.config.get().oast;
        let explicit = self.explicit_lengths(&c)?;
        if !c.server.trim().is_empty() {
            let ep = Endpoint::parse(&c.server).map_err(oast_err)?;
            public_gate(&ep.host, c.allow_public)?;
            for d in &c.domains {
                public_gate(d, c.allow_public)?;
            }
            let mut cfg = OastCfg::new(c.server);
            cfg.token = token;
            cfg.domains = c.domains;
            if let Some(l) = explicit {
                cfg.lengths = l;
            }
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

    /// Whether a live session still matches the configuration (server, token, known lengths).
    /// It then takes the configured domains over.
    fn still_live(&self, cands: &[OastCfg], l: &Live) -> bool {
        let o = self.config.get().oast;
        let matching = cands.iter().find(|c| {
            c.server == l.server
                && c.token == l.token
                && match self.known_lengths(&o, &c.server) {
                    Ok(Some(k)) => k == l.s.lengths(),
                    _ => true,
                }
        });
        if let Some(c) = matching {
            for s in l.full.iter().chain([&l.s]) {
                s.set_domains(&c.domains);
            }
        }
        matching.is_some()
    }

    /// The saved session: `(server, state)`. A session left in `state.sqlite` by an older kaged
    /// moves to the vault first. Also the states of the full ones before it.
    async fn load_saved(&self) -> Option<(String, SessionState, Vec<SessionState>)> {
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
            let full = v["full"].as_array().into_iter().flatten();
            Some((
                v["server"].as_str()?.to_owned(),
                saved_state(&v)?,
                full.filter_map(saved_state).collect(),
            ))
        })
        .await
        .ok()
        .flatten()
    }

    /// Persists the sessions in the vault (a private key never lands in `state.sqlite`).
    async fn save(&self, l: &Live) {
        let Some(mut v) = state_to_save(&l.s) else {
            return;
        };
        let full: Vec<Value> = l.full.iter().filter_map(|s| state_to_save(s)).collect();
        v["server"] = json!(l.server);
        v["full"] = json!(full);
        let raw = v.to_string();
        let vault = Arc::clone(&self.vault);
        let meta = json!({"server": l.server});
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
        let Some((server, st, full)) = self.load_saved().await else {
            return Ok(None);
        };
        let Some(cfg) = cands.iter().find(|c| c.server == server) else {
            return Ok(None);
        };
        // A saved session whose lengths differ from the server's current lengths is not
        // resumed (the server would see no hits for its ids).
        let Ok(saved) = IdLengths::new(st.correlation_id.len(), st.nonce_len) else {
            return Ok(None);
        };
        let o = self.config.get().oast;
        if let Some(known) = self.known_lengths(&o, &server)?
            && known != saved
        {
            tracing::debug!(
                "oast: saved session on {server} has lengths {}/{}, configured/cached {}/{}: not resumed",
                saved.correlation,
                saved.nonce,
                known.correlation,
                known.nonce
            );
            return Ok(None);
        }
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
        let full = full
            .into_iter()
            .filter_map(|st| Session::restore(&pinned, st).ok().map(Arc::new));
        Ok(Some(Live {
            server,
            token: cfg.token.clone(),
            s: Arc::new(s),
            full: full.collect(),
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
            if self.still_live(&cands, l) {
                if let Some(r) = rules {
                    crate::egress::infra_addrs_ok(r, &l.s.endpoint().host, &l.addrs)?;
                }
                return Ok(Arc::clone(&l.s));
            }
            // The configuration or token moved on (e.g. a self-hosted server replaced the pool,
            // or `oast.token` was updated).
            *g = None;
        }
        let single = cands.len() == 1;
        match self.restore(&cands, rules).await {
            Ok(Some(l)) => {
                let s = Arc::clone(&l.s);
                *g = Some(l);
                return Ok(s);
            }
            Ok(None) => {}
            // A new session would replace the saved one and lose its hits. Out of a pool, another
            // server may answer.
            Err(e) if single => return Err(e),
            Err(_) => {}
        }
        let mut last: Option<CallError> = None;
        for cfg in &cands {
            let (mut pinned, addrs) = match vetted(cfg, rules).await {
                Ok(v) => v,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            };
            match self.resolve_lengths(&mut pinned).await {
                Ok(Some(note)) => self.set_notice(note),
                Ok(None) => {}
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            }
            match Session::register(&pinned).await {
                Ok(s) => {
                    let s = Arc::new(s);
                    let l = g.insert(Live {
                        server: cfg.server.clone(),
                        token: cfg.token.clone(),
                        s: Arc::clone(&s),
                        full: Vec::new(),
                        addrs,
                    });
                    self.save(l).await;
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

    /// Registers the session that follows `s`, which takes no more files. `None`: there are
    /// [`MAX_SESSIONS`], or the configuration moved on.
    async fn next_session(
        &self,
        s: &Arc<Session>,
        token: Option<String>,
        rules: Option<&ScopeRules>,
    ) -> Result<Option<Arc<Session>>, CallError> {
        let cands = self.candidates(token)?;
        let mut g = self.session.lock().await;
        let Some(l) = g.as_mut().filter(|l| l.full.len() + 1 < MAX_SESSIONS) else {
            return Ok(None);
        };
        if !Arc::ptr_eq(&l.s, s) {
            // Another call has registered it.
            return Ok(Some(Arc::clone(&l.s)));
        }
        let Some(cfg) = cands.iter().find(|c| c.server == l.server) else {
            return Ok(None);
        };
        let (mut pinned, addrs) = vetted(cfg, rules).await?;
        pinned.lengths = s.lengths();
        let next = Arc::new(Session::register(&pinned).await.map_err(oast_err)?);
        l.full.push(std::mem::replace(&mut l.s, Arc::clone(&next)));
        l.addrs.extend(addrs);
        self.save(l).await;
        Ok(Some(next))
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
        if g.as_ref().is_some_and(|l| self.still_live(&cands, l)) {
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
        let p = self
            .new_probe(cx, label, purpose, token, None, false)
            .await?;
        Ok((p.nonce, p.domain))
    }

    /// A new probe on `domain` (default: the first domain), optionally a short probe.
    pub(crate) async fn new_probe(
        &self,
        cx: &Cx,
        label: &str,
        purpose: &str,
        token: Option<String>,
        domain: Option<&str>,
        short: bool,
    ) -> Result<Probe, CallError> {
        let s = self
            .session(token, crate::egress::enforced_rules(cx).as_ref())
            .await?;
        self.flush_notice(&cx.d, &cx.s.id);
        let threshold = cx
            .scan_threshold
            .map(kage_scan::Confidence::as_str)
            .unwrap_or("");
        self.record_probe(
            &s,
            ProbeSpec {
                label,
                session: &cx.s.id,
                purpose,
                threshold,
                domain,
                short,
            },
        )
    }

    fn record_probe(&self, s: &Session, spec: ProbeSpec<'_>) -> Result<Probe, CallError> {
        let p = if spec.short {
            s.short_probe(spec.domain)
        } else {
            match spec.domain {
                Some(d) => s.next_probe_on(d),
                None => s.next_probe(),
            }
        }
        .map_err(oast_err)?;
        self.state
            .conn()
            .execute(
                "INSERT INTO oast_probes(nonce,domain,label,session,purpose,created,threshold,short) VALUES(?,?,?,?,?,?,?,?)",
                params![p.nonce, p.domain, spec.label, spec.session, spec.purpose, now(), spec.threshold, i64::from(spec.short)],
            )
            .map_err(db_err)?;
        Ok(p)
    }

    /// Records the ready URL of a probe (`oast.new`).
    pub(crate) fn set_probe_url(&self, nonce: &str, url: &str) -> Result<(), CallError> {
        self.state
            .conn()
            .execute(
                "UPDATE oast_probes SET url=? WHERE nonce=?",
                params![url, nonce],
            )
            .map(drop)
            .map_err(db_err)
    }

    /// Records the hosted file of a probe (`oast.upload`).
    pub(crate) fn set_probe_file(
        &self,
        nonce: &str,
        url: &str,
        file: &Value,
    ) -> Result<(), CallError> {
        self.state
            .conn()
            .execute(
                "UPDATE oast_probes SET url=?, file=? WHERE nonce=?",
                params![url, file.to_string(), nonce],
            )
            .map(drop)
            .map_err(db_err)
    }

    /// Creates a probe and hosts `data` on its session, so fetches arrive as hits of it.
    pub(crate) async fn upload_file(
        &self,
        cx: &Cx,
        label: &str,
        token: Option<String>,
        domain: Option<&str>,
        name: &str,
        data: &[u8],
    ) -> Result<(Probe, HostedFile), CallError> {
        let rules = crate::egress::enforced_rules(cx);
        let s = self.session(token.clone(), rules.as_ref()).await?;
        self.flush_notice(&cx.d, &cx.s.id);
        let spec = ProbeSpec {
            label,
            session: &cx.s.id,
            purpose: "probe",
            threshold: cx
                .scan_threshold
                .map(kage_scan::Confidence::as_str)
                .unwrap_or(""),
            domain,
            short: false,
        };
        let file = UploadFile { name, data };
        let mut hosted = self.host_file(&s, spec, &file).await?;
        if matches!(hosted, Err(kage_oast::Error::SessionFull(_)))
            && let Some(next) = self.next_session(&s, token, rules.as_ref()).await?
        {
            hosted = self.host_file(&next, spec, &file).await?;
        }
        hosted.map_err(oast_err)
    }

    /// Hosts `file` on `s` for a new probe; no probe is left behind when the server refuses.
    async fn host_file(
        &self,
        s: &Session,
        spec: ProbeSpec<'_>,
        file: &UploadFile<'_>,
    ) -> Result<Result<(Probe, HostedFile), kage_oast::Error>, CallError> {
        let p = self.record_probe(s, spec)?;
        match s.host_file(&p, file).await {
            Ok(f) => Ok(Ok((p, f))),
            Err(e) => {
                let _ = self
                    .state
                    .conn()
                    .execute("DELETE FROM oast_probes WHERE nonce=?", params![p.nonce]);
                Ok(Err(e))
            }
        }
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

    /// Polls the server once and stores new hits; `correlate(texts)` finds the exchange whose
    /// request has one of them. With `rules`, the session's pinned addresses are checked first.
    pub(crate) async fn poll(
        &self,
        rules: Option<&ScopeRules>,
        correlate: impl Fn(&[String]) -> String,
    ) -> Result<Polled, CallError> {
        let (s, full) = {
            let mut g = self.session.lock().await;
            let Some(l) = g.as_ref() else {
                return Ok(empty_polled());
            };
            // A session on a server the configuration no longer names is dropped.
            if !self
                .candidates(l.token.clone())
                .is_ok_and(|cands| self.still_live(&cands, l))
            {
                *g = None;
                return Ok(empty_polled());
            }
            if let Some(r) = rules {
                crate::egress::infra_addrs_ok(r, &l.s.endpoint().host, &l.addrs)?;
            }
            (Arc::clone(&l.s), l.full.clone())
        };
        let domains = s.domains();
        let mut batch = match poll_registered(&s).await {
            Ok(b) => b,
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
        if !full.is_empty() {
            // Every session is handed what names none: the current one takes it.
            let earlier = full.iter().map(|f| f.correlation_id().to_owned()).collect();
            batch
                .interactions
                .retain(|i| i.nonce.is_some() || !i.names_session(&earlier));
            for f in &full {
                match poll_registered(f).await {
                    Ok(b) => {
                        batch.skipped += b.skipped;
                        let own = b.interactions.into_iter().filter(|i| i.nonce.is_some());
                        batch.interactions.extend(own);
                    }
                    Err(e) => tracing::warn!("oast: poll an earlier session: {e}"),
                }
            }
        }
        let mut out = Vec::new();
        let mut shared_new = Vec::new();
        let mut delta = Lost {
            skipped: batch.skipped as u64,
            foreign: batch.foreign as u64,
            backlog: batch.backlog as u64,
            ..Lost::default()
        };
        // The server has forgotten what it handed out: an entry that cannot be stored now
        // waits for the next poll.
        let mut waiting = std::mem::take(&mut *self.unstored.lock().expect("oast unstored"));
        waiting.extend(batch.interactions);
        waiting.retain(|i| {
            match self.store(i, &domains, &correlate) {
                Ok(Stored::Hit(h)) => out.push(h),
                Ok(Stored::Unattributed(h, dropped)) => {
                    delta.dropped += dropped;
                    shared_new.push(h);
                }
                Ok(Stored::WildcardOnly) => delta.wildcard += 1,
                Ok(Stored::Orphan) => delta.orphaned += 1,
                Err(e) => {
                    tracing::warn!("oast: store a hit, will try again: {}", e.message);
                    return true;
                }
            }
            false
        });
        if !waiting.is_empty() {
            let mut unstored = self.unstored.lock().expect("oast unstored");
            unstored.append(&mut waiting);
            delta.dropped += kage_oast::keep_within(&mut unstored, MAX_UNSTORED) as u64;
        }
        let lost = self.add_lost(delta);
        Ok(Polled {
            hits: out,
            shared_new,
            unattributed: self.unattributed_count()?,
            lost,
        })
    }

    fn probe_row(&self, nonce: &str) -> Result<Option<ProbeRow>, CallError> {
        self.state
            .conn()
            .query_row(
                "SELECT label,session,purpose,threshold,domain,short FROM oast_probes WHERE nonce=?",
                params![nonce],
                |r| {
                    Ok(ProbeRow {
                        label: r.get(0)?,
                        session: r.get(1)?,
                        purpose: r.get(2)?,
                        threshold: r.get(3)?,
                        domain: r.get(4)?,
                        short: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)
    }

    fn store(
        &self,
        i: &Interaction,
        domains: &[String],
        correlate: &impl Fn(&[String]) -> String,
    ) -> Result<Stored, CallError> {
        let mut hit = None;
        if let Some(n) = i.nonce.as_deref() {
            let n = n.to_ascii_lowercase();
            hit = self.probe_row(&n)?.map(|probe| (n, probe));
        }
        if hit.is_none()
            && let Some(n) = i.short_name(domains)
        {
            hit = self
                .probe_row(&n)?
                .filter(|probe| probe.short)
                .map(|probe| (n, probe));
        }
        let Some((nonce, probe)) = hit else {
            return match i.source {
                Source::Shared => {
                    let (h, dropped) = self.insert_unattributed(i)?;
                    Ok(Stored::Unattributed(h, dropped))
                }
                Source::Wildcard => Ok(Stored::WildcardOnly),
                Source::Session => Ok(Stored::Orphan),
            };
        };
        let exchange = if probe.purpose == "probe" {
            correlate(&probe.carried_as(&nonce))
        } else {
            String::new()
        };
        let source = source_str(i.source);
        let c = self.state.conn();
        let ts = now();
        c.execute(
            "INSERT INTO oast_hits(nonce,protocol,remote,q_type,full_id,raw_request,raw_response,smtp_from,ts,exchange,source) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params![nonce, i.protocol, i.remote_address, i.q_type, i.full_id, i.raw_request, i.raw_response, i.smtp_from, ts, exchange, source],
        )
        .map_err(db_err)?;
        Ok(Stored::Hit(Hit {
            id: c.last_insert_rowid(),
            nonce,
            protocol: i.protocol.clone(),
            remote: i.remote_address.clone(),
            purpose: probe.purpose,
            label: probe.label,
            session: probe.session,
            raw_request: i.raw_request.clone(),
            smtp_from: i.smtp_from.clone(),
            exchange,
            threshold: probe.threshold,
            ts,
            q_type: i.q_type.clone(),
            full_id: i.full_id.clone(),
            raw_response: i.raw_response.clone(),
            source: source.to_owned(),
        }))
    }

    /// Stores a shared hit that belongs to no probe; keeps the newest 1000.
    fn insert_unattributed(&self, i: &Interaction) -> Result<(Hit, u64), CallError> {
        let c = self.state.conn();
        let ts = now();
        c.execute(
            "INSERT INTO oast_hits(nonce,protocol,remote,q_type,full_id,raw_request,raw_response,smtp_from,ts,exchange,source) VALUES('',?,?,?,?,?,?,?,?,?,'shared')",
            params![i.protocol, i.remote_address, i.q_type, i.full_id, i.raw_request, i.raw_response, i.smtp_from, ts, ""],
        )
        .map_err(db_err)?;
        let id = c.last_insert_rowid();
        c.execute(
            "DELETE FROM oast_hits WHERE nonce='' AND source='shared' AND id NOT IN (SELECT id FROM oast_hits WHERE nonce='' AND source='shared' ORDER BY id DESC LIMIT 1000)",
            [],
        )
        .map_err(db_err)?;
        let dropped = c.changes();
        Ok((
            Hit {
                id,
                nonce: String::new(),
                protocol: i.protocol.clone(),
                remote: i.remote_address.clone(),
                purpose: String::new(),
                label: String::new(),
                session: String::new(),
                raw_request: i.raw_request.clone(),
                smtp_from: i.smtp_from.clone(),
                exchange: String::new(),
                threshold: String::new(),
                ts,
                q_type: i.q_type.clone(),
                full_id: i.full_id.clone(),
                raw_response: i.raw_response.clone(),
                source: "shared".to_owned(),
            },
            dropped,
        ))
    }

    fn add_lost(&self, delta: Lost) -> Lost {
        let c = self.state.conn();
        let cur: Lost = c
            .query_row("SELECT v FROM kv WHERE k='oast.lost'", [], |r| {
                r.get::<_, String>(0)
            })
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let next = cur.add(delta);
        let raw = serde_json::to_string(&next).unwrap_or_default();
        let _ = c.execute(
            "INSERT OR REPLACE INTO kv(k,v) VALUES('oast.lost',?)",
            params![raw],
        );
        next
    }

    /// Counters of entries that did not become hits of a probe.
    pub(crate) fn lost(&self) -> Lost {
        self.state
            .kv_get("oast.lost")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub(crate) fn unattributed_count(&self) -> Result<usize, CallError> {
        let n: i64 = self
            .state
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM oast_hits WHERE nonce='' AND source='shared'",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        Ok(n.max(0) as usize)
    }

    /// Unattributed shared hits kept, with id > `after`.
    pub(crate) fn shared_hits(&self, after: i64, limit: usize) -> Result<Vec<Hit>, CallError> {
        let c = self.state.conn();
        let mut stmt = c
            .prepare(&format!(
                "SELECT {HIT_COLS} FROM oast_hits h LEFT JOIN oast_probes p ON p.nonce=h.nonce WHERE h.nonce='' AND h.source='shared' AND h.id>?1 ORDER BY h.id LIMIT ?2"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![after, limit as i64], hit_row)
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
    }

    /// Tests the configured server end to end and returns the crate's result with one plain
    /// sentence per problem.
    pub(crate) async fn check(
        &self,
        cx: &Cx,
        token: Option<String>,
    ) -> Result<(ServerCheck, Vec<String>), CallError> {
        let cands = self.candidates(token)?;
        let cfg = cands
            .into_iter()
            .next()
            .ok_or_else(|| CallError::runtime("oast: no server to check"))?;
        let rules = crate::egress::enforced_rules(cx);
        let (mut pinned, _) = vetted(&cfg, rules.as_ref()).await?;
        let o = self.config.get().oast;
        let explicit = self.explicit_lengths(&o)?;
        let mut problems = Vec::new();
        if explicit.is_none() {
            let host = Endpoint::parse(&pinned.server).map_err(oast_err)?.host;
            if let Some(cached) = self.cached_lengths(&pinned.server) {
                pinned.lengths = cached;
            } else if !is_known_public_server(&host) {
                match detect_lengths(&pinned).await {
                    Ok(l) => {
                        self.save_cached_lengths(&pinned.server, l);
                        pinned.lengths = l;
                    }
                    Err(e) => {
                        let l = IdLengths::default();
                        pinned.lengths = l;
                        let msg = format!(
                            "Could not measure the server's id lengths ({e}); using the defaults {}/{}: set oast.id_length and oast.nonce_length if the server uses other lengths.",
                            l.correlation, l.nonce
                        );
                        self.set_notice(format!("oast: {msg}"));
                        problems.push(msg);
                    }
                }
            }
        }
        let check = match check_server(&pinned).await {
            Ok(c) => c,
            Err(e) => {
                let msg = e.to_string();
                let hint = "check oast.server, oast.token, the domains in oast.domains and the id lengths oast.id_length/oast.nonce_length";
                return Err(match e {
                    kage_oast::Error::Unauthorized => {
                        CallError::runtime(format!("oast: {msg}")).with_hint(hint)
                    }
                    kage_oast::Error::Check(_) => {
                        CallError::runtime(format!("oast: {msg}")).with_hint(hint)
                    }
                    _ => oast_err(e),
                });
            }
        };
        if let Some(configured) = explicit {
            if configured != check.lengths {
                problems.push(format!(
                    "The configured id lengths {}/{} differ from the server's {}/{}: set oast.id_length and oast.nonce_length to {}/{}.",
                    configured.correlation,
                    configured.nonce,
                    check.lengths.correlation,
                    check.lengths.nonce,
                    check.lengths.correlation,
                    check.lengths.nonce
                ));
            }
        } else if problems.is_empty() {
            self.save_cached_lengths(&pinned.server, check.lengths);
        }
        for d in &check.domains {
            if !d.http {
                problems.push(format!(
                    "No HTTP interaction came back for {}: check that the domain belongs to the server and that the token and id lengths are right.",
                    d.domain
                ));
            }
            if d.dns == Some(false) {
                problems.push(format!(
                    "{} is not delegated to the server: looking up a payload host under it did not reach the server (add an NS or a wildcard record).",
                    d.domain
                ));
            }
        }
        if !check.dynamic_response {
            problems.push(
                "The server does not choose HTTP answers: start it with -dynamic-resp to use oast.new's status, header, body, delay and path."
                    .to_owned(),
            );
        }
        if !check.wildcard {
            problems.push(
                "The server does not record names without an id: start it with -wildcard for short probes and aws.<domain> metadata names."
                    .to_owned(),
            );
        }
        match &check.capabilities {
            Some(caps) if !caps.upload => problems.push(
                "The server does not host files: start it with -upload (v1.4 or later).".to_owned(),
            ),
            None => problems.push(
                "The server did not report its capabilities (older than v1.4): hosting files needs -upload on v1.4 or later."
                    .to_owned(),
            ),
            _ => {}
        }
        if let Some(listeners) = &check.listeners {
            for l in listeners {
                if !l.reachable {
                    problems.push(format!(
                        "Listener {} on port {} is not reachable from here: check the server's firewall and that the listener is enabled.",
                        l.name, l.port
                    ));
                }
            }
        }
        Ok((check, problems))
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

    /// The stored hit `id` (any probe purpose, or an unattributed shared hit).
    pub(crate) fn hit(&self, id: i64) -> Result<Option<Hit>, CallError> {
        let c = self.state.conn();
        match c.query_row(
            &format!("SELECT {HIT_COLS} FROM oast_hits h LEFT JOIN oast_probes p ON p.nonce=h.nonce WHERE h.id=?1"),
            params![id],
            hit_row,
        ) {
            Ok(h) => Ok(Some(h)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(db_err(e)),
        }
    }

    /// Probes, newest first, with their hit counts, ready URL, hosted file and short flag.
    pub(crate) fn probes(&self, limit: usize) -> Result<Vec<Value>, CallError> {
        let c = self.state.conn();
        let mut stmt = c
            .prepare("SELECT p.nonce,p.domain,p.label,p.session,p.purpose,p.created,(SELECT COUNT(*) FROM oast_hits h WHERE h.nonce=p.nonce),p.url,p.file,p.short FROM oast_probes p ORDER BY p.created DESC, p.rowid DESC LIMIT ?")
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let raw_file: String = r.get(8)?;
                let file: Value = if raw_file.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&raw_file).unwrap_or(Value::String(raw_file))
                };
                Ok(json!({
                    "probe": format!("kage://oast/{}", r.get::<_, String>(0)?),
                    "domain": r.get::<_, String>(1)?,
                    "label": r.get::<_, String>(2)?,
                    "session": r.get::<_, String>(3)?,
                    "purpose": r.get::<_, String>(4)?,
                    "t": r.get::<_, i64>(5)?,
                    "hits": r.get::<_, i64>(6)?,
                    "url": r.get::<_, String>(7)?,
                    "file": file,
                    "short": r.get::<_, i64>(9)? != 0,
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
            let p = o
                .record_probe(
                    &s,
                    ProbeSpec {
                        label: "l",
                        session: "sess",
                        purpose: "probe",
                        threshold: "",
                        domain: None,
                        short: false,
                    },
                )
                .expect("probe");
            (p.nonce, p.domain)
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
        let hits = o.poll(None, |_| String::new()).await.expect("poll").hits;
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
                .hits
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
        // Explicit lengths skip the pre-registration length measurement.
        f.config.set("oast.id_length", "20").expect("id length");
        f.config
            .set("oast.nonce_length", "13")
            .expect("nonce length");
        assert!(o.resume(None, None).await.is_err());
        assert!(!o.active().await, "unreachable server must not be cached");
        assert!(o.session(None, None).await.is_err());
        assert!(!o.active().await);
    }

    #[tokio::test]
    async fn custom_lengths_are_measured_once_and_kept() {
        use kage_oast::mock::MockConfig;
        let mock = MockServer::start_with(MockConfig {
            lengths: IdLengths::new(10, 8).expect("lengths"),
            domains: vec!["oast-a.test".into(), "oast-b.test".into()],
            wildcard: true,
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let f = Fixture::new("measure-once");
        f.config.set("oast.server", &mock.url()).expect("server");
        f.config
            .commit(
                crate::config::Layer::Project,
                "oast.domains",
                &crate::config::Edit::Json(json!(["oast-b.test"])),
            )
            .expect("domains");
        let o = f.oast();
        let mut cfg = o.candidates(None).expect("cfg").remove(0);
        let before = mock.request_count();
        assert!(
            o.resolve_lengths(&mut cfg)
                .await
                .expect("resolve")
                .is_none()
        );
        assert!(
            mock.request_count() > before,
            "the first resolution measures"
        );
        assert_eq!(cfg.lengths, IdLengths::new(10, 8).expect("lengths"));
        let mut cfg2 = o.candidates(None).expect("cfg").remove(0);
        let measured = mock.request_count();
        assert!(
            o.resolve_lengths(&mut cfg2)
                .await
                .expect("resolve")
                .is_none()
        );
        assert_eq!(
            mock.request_count(),
            measured,
            "the kept lengths are reused"
        );
        assert_eq!(cfg2.lengths, IdLengths::new(10, 8).expect("lengths"));

        let s = o.session(None, None).await.expect("register");
        assert_eq!(s.lengths(), IdLengths::new(10, 8).expect("lengths"));
        let p = s
            .next_probe_on("oast-b.test")
            .expect("probe on second domain");
        assert!(p.domain.ends_with(".oast-b.test"), "{}", p.domain);
        assert!(
            s.next_probe_on("oast-c.test").is_err(),
            "an unknown domain is refused"
        );
    }

    #[tokio::test]
    async fn a_saved_session_with_other_lengths_is_not_resumed() {
        use kage_oast::mock::MockConfig;
        let mock = MockServer::start_with(MockConfig {
            lengths: IdLengths::new(10, 8).expect("lengths"),
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let f = Fixture::new("length-change");
        f.config.set("oast.server", &mock.url()).expect("server");
        {
            let o = f.oast();
            let s = o.session(None, None).await.expect("register");
            o.record_probe(
                &s,
                ProbeSpec {
                    label: "l",
                    session: "sess",
                    purpose: "probe",
                    threshold: "",
                    domain: None,
                    short: false,
                },
            )
            .expect("probe");
        }
        f.config.set("oast.id_length", "20").expect("id");
        f.config.set("oast.nonce_length", "13").expect("nonce");
        let o = f.oast();
        assert!(
            !o.resume(None, None).await.expect("resume"),
            "lengths differ"
        );
        assert!(!o.active().await);
    }

    #[tokio::test]
    async fn poll_keeps_shared_hits_apart_and_counts_wildcard_noise() {
        use kage_oast::mock::MockConfig;
        let mock = MockServer::start_with(MockConfig {
            lengths: IdLengths::new(10, 8).expect("lengths"),
            domains: vec!["oast-a.test".into()],
            wildcard: true,
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let f = Fixture::new("unattributed");
        f.config.set("oast.server", &mock.url()).expect("server");
        let o = f.oast();
        let s = o.session(None, None).await.expect("register");
        let p = o
            .record_probe(
                &s,
                ProbeSpec {
                    label: "l",
                    session: "sess",
                    purpose: "probe",
                    threshold: "",
                    domain: None,
                    short: false,
                },
            )
            .expect("probe");
        let full = p.domain.split('.').next().expect("label").to_owned();
        let now = jiff::Timestamp::now().to_string();
        // A shared LDAP bind that names the probe id is attributed to it.
        mock.push_shared_entry(
            json!({
                "protocol": "ldap",
                "unique-id": full,
                "full-id": full,
                "raw-request": format!("Type=Bind\nAuthenticationChoice=simple\nUser=cn={full}\nPass=x"),
                "remote-address": "203.0.113.7:1389",
                "timestamp": now,
            })
            .to_string()
            .as_bytes(),
        );
        // An SMB capture without the id belongs to no probe.
        mock.push_shared_entry(
            json!({
                "protocol": "smb",
                "unique-id": "",
                "full-id": "",
                "raw-request": "user::domain:1122334455667788:00112233445566778899aabbccddeeff:ffeeddccbbaa99887766554433221100",
                "remote-address": "203.0.113.8",
                "timestamp": now,
            })
            .to_string()
            .as_bytes(),
        );
        // Wildcard noise belonging to no short probe is only counted.
        mock.push_wildcard_entry(
            json!({
                "protocol": "http",
                "unique-id": "noise.oast-a.test",
                "full-id": "noise.oast-a.test",
                "raw-request": "GET / HTTP/1.1\r\nHost: noise.oast-a.test\r\n\r\n",
                "remote-address": "203.0.113.9",
                "timestamp": now,
            })
            .to_string()
            .as_bytes(),
        );
        let polled = o.poll(None, |_| String::new()).await.expect("poll");
        assert_eq!(polled.hits.len(), 1, "the LDAP bind is attributed");
        assert_eq!(polled.hits[0].nonce, p.nonce);
        assert_eq!(polled.hits[0].source, "shared");
        assert_eq!(polled.shared_new.len(), 1);
        assert_eq!(polled.shared_new[0].source, "shared");
        assert_eq!(polled.unattributed, 1);
        assert_eq!(polled.lost.wildcard, 1, "wildcard noise is counted");
        let kept = o.shared_hits(0, 10).expect("shared");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].protocol, "smb");
        assert!(o.hits(None, "probe", 0, 10).expect("hits").len() == 1);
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
            f.config.set("oast.id_length", "20").expect("id");
            f.config.set("oast.nonce_length", "13").expect("nonce");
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
