//! The OAST manager: one persisted Interactsh session per project, probes per placeholder or
//! request, background polling, and hit ↔ exchange correlation by nonce.

use std::sync::Arc;

use kage_oast::{
    Config as OastCfg, Endpoint, Interaction, Session, SessionState, is_known_public_server,
};
use kage_script::CallError;
use rusqlite::params;
use serde_json::{Value, json};

use crate::config::ConfigFile;
use crate::state::{StateDb, db_err};
use crate::util::now;

/// Probes stay polled for this long after their creation.
pub(crate) const PROBE_TTL: i64 = 24 * 3600;

pub(crate) struct Oast {
    session: tokio::sync::Mutex<Option<Arc<Session>>>,
    state: Arc<StateDb>,
    config: Arc<ConfigFile>,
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
}

impl Hit {
    pub(crate) fn json(&self) -> Value {
        let mut raw: String = self.raw_request.chars().take(2048).collect();
        if raw.len() < self.raw_request.len() {
            raw.push('…');
        }
        json!({
            "id": self.id,
            "probe": format!("kage://oast/{}", self.nonce),
            "protocol": self.protocol,
            "from": self.remote,
            "smtp_from": self.smtp_from,
            "exchange": if self.exchange.is_empty() { Value::Null } else { json!(format!("kage://ex/{}", self.exchange)) },
            "raw": raw,
        })
    }
}

fn oast_err(e: kage_oast::Error) -> CallError {
    CallError::runtime(format!("oast: {e}"))
}

impl Oast {
    pub(crate) fn new(state: Arc<StateDb>, config: Arc<ConfigFile>) -> Self {
        Self {
            session: tokio::sync::Mutex::new(None),
            state,
            config,
        }
    }

    fn cfg(&self, token: Option<String>) -> Result<OastCfg, CallError> {
        let c = self.config.get().oast;
        if c.server.trim().is_empty() {
            return Err(CallError::new("oast_unconfigured", "no Interactsh server configured", 2)
                .with_hint("kage call config.set '{\"key\":\"oast.server\",\"value\":\"oast.example.com\"}' (or KAGE_OAST_SERVER); token: kage secret set oast.token TOKEN"));
        }
        let ep = Endpoint::parse(&c.server).map_err(oast_err)?;
        if is_known_public_server(&ep.host) && !c.allow_public {
            return Err(CallError::new(
                "oast_public",
                format!(
                    "{} is a public Interactsh server: its operator sees every callback",
                    ep.host
                ),
                2,
            )
            .with_hint("self-host one, or set oast.allow_public=true"));
        }
        let mut cfg = OastCfg::new(c.server);
        cfg.token = token;
        Ok(cfg)
    }

    /// The registered session (restored from state, else registered now).
    pub(crate) async fn session(&self, token: Option<String>) -> Result<Arc<Session>, CallError> {
        let mut g = self.session.lock().await;
        if let Some(s) = g.as_ref() {
            return Ok(Arc::clone(s));
        }
        let cfg = self.cfg(token)?;
        if let Some(saved) = self.state.kv_get("oast.session")
            && let Ok(v) = serde_json::from_str::<Value>(&saved)
            && v["server"].as_str() == Some(cfg.server.as_str())
        {
            let st = SessionState {
                correlation_id: v["correlation_id"].as_str().unwrap_or_default().to_owned(),
                secret_key: v["secret_key"].as_str().unwrap_or_default().to_owned(),
                private_key_der: hex::decode(v["private_key_der"].as_str().unwrap_or_default())
                    .unwrap_or_default(),
            };
            if let Ok(s) = Session::restore(&cfg, st) {
                // The server may have forgotten us (restart, expiry): register again.
                let _ = s.register_again().await;
                let s = Arc::new(s);
                *g = Some(Arc::clone(&s));
                return Ok(s);
            }
        }
        let s = Session::register(&cfg).await.map_err(oast_err)?;
        let st = s.state().map_err(oast_err)?;
        self.state.kv_set(
            "oast.session",
            &json!({"server": cfg.server, "correlation_id": st.correlation_id, "secret_key": st.secret_key, "private_key_der": hex::encode(&st.private_key_der)}).to_string(),
        )?;
        let s = Arc::new(s);
        *g = Some(Arc::clone(&s));
        Ok(s)
    }

    /// Whether a session is registered (polling needs one).
    pub(crate) async fn active(&self) -> bool {
        self.session.lock().await.is_some()
    }

    /// A new probe; `purpose` is `probe` or `mail`.
    pub(crate) async fn probe(
        &self,
        label: &str,
        session: &str,
        purpose: &str,
        token: Option<String>,
    ) -> Result<(String, String), CallError> {
        let s = self.session(token).await?;
        let p = s.next_probe().map_err(oast_err)?;
        self.state
            .conn()
            .execute(
                "INSERT INTO oast_probes(nonce,domain,label,session,purpose,created) VALUES(?,?,?,?,?,?)",
                params![p.nonce, p.domain, label, session, purpose, now()],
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
    /// carried a nonce.
    pub(crate) async fn poll(
        &self,
        correlate: impl Fn(&str) -> String,
    ) -> Result<Vec<Hit>, CallError> {
        let s = match self.session.lock().await.as_ref() {
            Some(s) => Arc::clone(s),
            None => return Ok(Vec::new()),
        };
        let batch = s.poll().await.map_err(oast_err)?;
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
        let Some(nonce) = i.nonce() else {
            return Ok(None);
        };
        let nonce = nonce.to_ascii_lowercase();
        let c = self.state.conn();
        let probe: Option<(String, String, String)> = c
            .query_row(
                "SELECT label,session,purpose FROM oast_probes WHERE nonce=?",
                params![nonce],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();
        let Some((label, session, purpose)) = probe else {
            return Ok(None);
        };
        drop(c);
        let exchange = if purpose == "probe" {
            correlate(&nonce)
        } else {
            String::new()
        };
        let c = self.state.conn();
        c.execute(
            "INSERT INTO oast_hits(nonce,protocol,remote,q_type,full_id,raw_request,smtp_from,ts,exchange) VALUES(?,?,?,?,?,?,?,?,?)",
            params![nonce, i.protocol, i.remote_address, i.q_type, i.full_id, i.raw_request, i.smtp_from, now(), exchange],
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
        }))
    }

    /// Stored hits of `nonce` (or every probe's) with id > `after`.
    pub(crate) fn hits(
        &self,
        nonce: Option<&str>,
        after: i64,
        limit: usize,
    ) -> Result<Vec<Hit>, CallError> {
        let c = self.state.conn();
        let mut stmt = c
            .prepare(
                "SELECT h.id,h.nonce,h.protocol,h.remote,p.purpose,p.label,p.session,h.raw_request,h.smtp_from,h.exchange FROM oast_hits h JOIN oast_probes p ON p.nonce=h.nonce WHERE (?1 IS NULL OR h.nonce=?1) AND h.id>?2 ORDER BY h.id LIMIT ?3",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![nonce, after, limit as i64], |r| {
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
                })
            })
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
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
