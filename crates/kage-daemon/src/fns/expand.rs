//! Placeholder expansion at send time: `{{acct:…}}`, `{{secret:…}}` (vault), `{{env:NAME}}`
//! (environment variables), `{{oast}}` / `{{oast:label}}` (one probe per distinct
//! placeholder), `{{mail:BOX}}` (mailbox address).

use std::collections::HashMap;
use std::sync::LazyLock;

use kage_script::CallError;
use kage_vault::template::{Expansion, Resolved, expand};
use regex::Regex;
use rusqlite::params;

use crate::daemon::Cx;

static OAST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{oast(?::([^{}\s]+))?\}\}").expect("valid literal regex"));

/// Probes created for one send, by placeholder text.
#[derive(Debug, Default, Clone)]
pub(crate) struct Probes {
    /// `(placeholder, nonce, domain)`.
    pub made: Vec<(String, String, String)>,
}

impl Probes {
    /// The created probes as sends return them: `[{probe: kage://oast/<nonce>, domain}]`.
    pub(crate) fn handles(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.made
                .iter()
                .map(|(_, n, d)| serde_json::json!({"probe": format!("kage://oast/{n}"), "domain": d}))
                .collect(),
        )
    }
}

/// Creates one probe per distinct `{{oast…}}` placeholder across `texts`.
pub(crate) async fn oast_probes(cx: &Cx, texts: &[&str]) -> Result<Probes, CallError> {
    let mut p = Probes::default();
    for t in texts {
        for c in OAST.captures_iter(t) {
            let ph = c[0].to_owned();
            if p.made.iter().any(|(x, _, _)| *x == ph) {
                continue;
            }
            let label = c.get(1).map_or("", |m| m.as_str()).to_owned();
            let token = token(cx).await;
            let (nonce, domain) = cx.d.oast.probe(cx, &label, "probe", token).await?;
            p.made.push((ph, nonce, domain));
        }
    }
    Ok(p)
}

/// The Interactsh token: oast.token in ~/.kage/config.toml, else vault secret oast.token, else
/// INTERACTSH_TOKEN.
pub(crate) async fn token(cx: &Cx) -> Option<String> {
    token_of(&cx.d).await
}

/// [`token`] without a session (the background poll loop). The Interactsh token: oast.token in
/// ~/.kage/config.toml, else vault secret oast.token, else INTERACTSH_TOKEN.
pub(crate) async fn token_of(d: &crate::daemon::Daemon) -> Option<String> {
    let configured = d.config.get().oast.token;
    if !configured.trim().is_empty() {
        return Some(configured.trim().to_owned());
    }
    let v = std::sync::Arc::clone(&d.vault);
    let from_vault =
        tokio::task::spawn_blocking(move || v.secret_get(None, None, "oast.token").ok())
            .await
            .ok()
            .flatten()
            .map(|(_, b)| String::from_utf8_lossy(&b).into_owned());
    from_vault.or_else(|| {
        std::env::var("INTERACTSH_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
    })
}

/// Expands every placeholder of `text` (blocking: vault reads).
pub(crate) fn expand_text(cx: &Cx, text: &str, probes: &Probes) -> Result<Expansion, CallError> {
    expand_kinds(cx, text, probes, Kinds::All)
}

/// Which placeholders an expansion fills; the others stay as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kinds<'a> {
    All,
    /// Everything but vault values: for text the target wrote, whose `{{secret:…}}` must not
    /// be filled in and sent back to it.
    NoVault,
    /// Only vault values: the caller's own edits of a recorded request.
    VaultOnly,
    /// Only these placeholders, as written: a recorded request's text, where the caller's
    /// edits are the only placeholders that are ours.
    Only(&'a [String]),
}

/// [`expand_text`] limited to `kinds`.
pub(crate) fn expand_kinds(
    cx: &Cx,
    text: &str,
    probes: &Probes,
    kinds: Kinds,
) -> Result<Expansion, CallError> {
    // Protect empty-label `{{oast:}}` so it passes through verbatim without trying to resolve
    // as `{{oast}}` (matching `OAST`, which requires a non-empty label after `:`).
    let (input, empty_oast_sentinel) = if text.contains("{{oast:}}") {
        let mut n = 0usize;
        let sentinel = loop {
            let s = format!("__KGOASTEMPTY{n}__");
            if !text.contains(&s) {
                break s;
            }
            n += 1;
        };
        (
            std::borrow::Cow::Owned(text.replace("{{oast:}}", &sentinel)),
            Some(sentinel),
        )
    } else {
        (std::borrow::Cow::Borrowed(text), None)
    };
    let mut cache: HashMap<String, Resolved> = HashMap::new();
    // An environment lookup's own error (no active environment, variable not set).
    let mut env_err: Option<CallError> = None;
    let mut out = expand(&input, |kind, arg| {
        // User-authored values: never filled into text the target wrote.
        let vault = matches!(kind, "acct" | "secret" | "env");
        let wanted = match kinds {
            Kinds::All => true,
            Kinds::NoVault => !vault,
            Kinds::VaultOnly => vault,
            Kinds::Only(list) => {
                let written = if arg.is_empty() {
                    format!("{{{{{kind}}}}}")
                } else {
                    format!("{{{{{kind}:{arg}}}}}")
                };
                list.contains(&written)
            }
        };
        if !wanted {
            return None;
        }
        let key = format!("{kind}:{arg}");
        if let Some(r) = cache.get(&key) {
            return Some(Ok(r.clone()));
        }
        let r = match kind {
            "acct" | "secret" => cx.d.vault.resolve(kind, arg)?,
            "env" => match super::environment::value(&cx.d.state.conn(), arg) {
                Ok(v) => Ok(Resolved::plain(v)),
                Err(e) => {
                    let msg = e.message.clone();
                    env_err.get_or_insert(e);
                    Err(msg)
                }
            },
            "oast" => {
                let ph = if arg.is_empty() {
                    "{{oast}}".to_owned()
                } else {
                    format!("{{{{oast:{arg}}}}}")
                };
                probes
                    .made
                    .iter()
                    .find(|(p, _, _)| *p == ph)
                    .map(|(_, _, d)| Resolved::plain(d.clone()))
                    .ok_or_else(|| "probe not created".to_owned())
            }
            "mail" => {
                cx.d.state
                    .conn()
                    .query_row(
                        "SELECT address FROM mail_boxes WHERE id=? OR label=?",
                        params![arg, arg],
                        |r| r.get::<_, String>(0),
                    )
                    .map(Resolved::plain)
                    .map_err(|_| format!("no mailbox {arg}"))
            }
            _ => return None,
        };
        if let Ok(r) = &r
            && kind != "acct"
        {
            cache.insert(key, r.clone());
        }
        Some(r)
    })
    .map_err(|e| {
        env_err.take().unwrap_or_else(|| {
            CallError::usage(e).with_hint(
                "placeholders: {{acct:NAME.FIELD}}, {{secret:LABEL}}, {{env:NAME}}, {{oast[:label]}}, {{mail:BOX}}",
            )
        })
    })?;
    if let Some(sentinel) = empty_oast_sentinel {
        out.text = out.text.replace(&sentinel, "{{oast:}}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oast_regex_ignores_empty_label_and_matches_valid_forms() {
        assert!(!OAST.is_match("{{oast:}}"));
        assert!(!OAST.is_match("prefix {{oast:}} suffix"));
        assert_eq!(OAST.find("{{oast}}").map(|m| m.as_str()), Some("{{oast}}"));
        let c = OAST.captures("x={{oast:ssrf}}").expect("labeled");
        assert_eq!(&c[0], "{{oast:ssrf}}");
        assert_eq!(c.get(1).map(|m| m.as_str()), Some("ssrf"));
        let found: Vec<&str> = OAST
            .find_iter("a={{oast}}&b={{oast:}}&c={{oast:x}}")
            .map(|m| m.as_str())
            .collect();
        assert_eq!(found, vec!["{{oast}}", "{{oast:x}}"]);
    }

    #[tokio::test]
    async fn empty_oast_label_mints_zero_probes_and_expands_without_error() {
        let td = super::super::http::test_support::TestDaemon::new("oast-empty-label");
        let probes = oast_probes(&td.cx, &["https://t.test/?x={{oast:}}"])
            .await
            .expect("no probe attempt");
        assert!(probes.made.is_empty(), "must mint 0 probes");
        let e = expand_text(&td.cx, "https://t.test/?x={{oast:}}", &probes)
            .expect("empty-label oast passes through");
        assert_eq!(e.text, "https://t.test/?x={{oast:}}");
        assert!(e.used.is_empty());

        // When both `{{oast}}` and `{{oast:}}` appear, only `{{oast}}` expands.
        let mut fake_probes = Probes::default();
        fake_probes.made.push((
            "{{oast}}".to_owned(),
            "n1".to_owned(),
            "n1.oast.test".to_owned(),
        ));
        let e2 =
            expand_text(&td.cx, "a={{oast}}&b={{oast:}}", &fake_probes).expect("mixed expansion");
        assert_eq!(e2.text, "a=n1.oast.test&b={{oast:}}");
    }
}
