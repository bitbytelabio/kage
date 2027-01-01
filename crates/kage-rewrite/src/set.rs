//! The compiled snapshot of the enabled rules and the run-time error log.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::Timestamp;
use serde::Serialize;

use crate::engine::expand_replace;
use crate::rule::{
    ACTION_REPLACE_BODY, ACTION_SET_BODY, CompiledRule, MAX_BODY_SIZE, PHASE_REQUEST,
    PHASE_RESPONSE, PHASE_WS_MESSAGE, RewriteRule, compile_rule,
};
use crate::{Error, Request, Response, trace};

/// Configures a compiled [`Set`].
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The instance sub-key of the sensitive-value fingerprint. Empty: sensitive values get no
    /// fingerprint at all.
    pub trace_key: Vec<u8>,
    /// Receives the run-time rule errors. Pass the same log to every [`Set::compile`] so the
    /// entries survive a reload. `None`: errors are not kept.
    pub errors: Option<Arc<ErrorLog>>,
}

/// An immutable snapshot of the enabled rules, compiled and in execution order —
/// priority ascending, then id ascending, so the highest priority applies last.
#[derive(Debug)]
pub struct Set {
    pub(crate) request: Vec<CompiledRule>,
    pub(crate) response: Vec<CompiledRule>,
    pub(crate) ws: Vec<CompiledRule>,
    load_errors: BTreeMap<i64, Error>,
    trace_key: Vec<u8>,
    errors: Option<Arc<ErrorLog>>,
}

/// What [`Set::apply_ws`] made of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRewrite {
    /// The new message.
    pub body: Vec<u8>,
    /// The rules that changed it, in order.
    pub rules: Vec<WsEditor>,
}

/// A rule that changed a WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsEditor {
    pub id: i64,
    pub name: String,
    /// One of its actions is sensitive: the message may hold a value nothing should store.
    pub sensitive: bool,
    /// The values its sensitive actions are configured with, without replacement templates.
    pub secrets: Vec<String>,
}

impl Set {
    /// The snapshot of the enabled rules. An enabled rule that fails
    /// validation is left out and reported by [`Set::load_errors`].
    pub fn compile(rules: &[RewriteRule], opts: Options) -> Set {
        let mut s = Set {
            request: Vec::new(),
            response: Vec::new(),
            ws: Vec::new(),
            load_errors: BTreeMap::new(),
            trace_key: opts.trace_key,
            errors: opts.errors,
        };
        let mut enabled: Vec<&RewriteRule> = rules.iter().filter(|r| r.enabled).collect();
        enabled.sort_by_key(|r| (r.priority, r.id)); // stable: duplicate keys keep their order
        for r in enabled {
            match compile_rule(r) {
                Err(e) => {
                    s.load_errors.insert(r.id, e);
                }
                Ok(c) if r.phase == PHASE_REQUEST => s.request.push(c),
                Ok(c) if r.phase == PHASE_WS_MESSAGE => s.ws.push(c),
                Ok(c) => s.response.push(c),
            }
        }
        s
    }

    /// Runs the enabled `ws_message` rules on one WebSocket message, in order, each seeing the
    /// output of the previous one. `handshake` is the upgrade request the matchers see;
    /// `in_scope` is as in [`crate::Input`]. Binary messages and messages over
    /// [`MAX_BODY_SIZE`] are left alone. A rule whose replacement fails changes nothing and
    /// records its error. Returns the new message only when it changed.
    pub fn apply_ws(
        &self,
        handshake: &Request,
        from_client: bool,
        binary: bool,
        body: &[u8],
        in_scope: Option<bool>,
    ) -> Option<WsRewrite> {
        if self.ws.is_empty() || binary || body.len() > MAX_BODY_SIZE {
            return None;
        }
        let no_resp = Response::default();
        let mut buf: Option<Vec<u8>> = None;
        let mut rules = Vec::new();
        for r in &self.ws {
            if !r.scope_matches(in_scope)
                || r.direction.is_some_and(|d| d != from_client)
                || !r.match_head(handshake, &no_resp)
            {
                continue;
            }
            // A rule is atomic: its writes land only when every action succeeded.
            let mut next: Option<Vec<u8>> = None;
            let mut failed = false;
            for a in &r.actions {
                let src = next.as_deref().or(buf.as_deref()).unwrap_or(body);
                let out = match (&a.re, a.typ.as_str()) {
                    (Some(re), ACTION_REPLACE_BODY) => match expand_replace(re, src, &a.value) {
                        Some(out) => out,
                        None => {
                            self.record_error(r.id, trace::ERR_CLASS_EXPANSION);
                            failed = true;
                            break;
                        }
                    },
                    (_, ACTION_SET_BODY) => a.value.as_bytes().into(),
                    _ => continue,
                };
                if *out != *src {
                    next = Some(out.into_owned());
                }
            }
            if !failed && next.is_some() {
                buf = next;
                rules.push(WsEditor {
                    id: r.id,
                    name: trace::snapshot_name(&r.snapshot),
                    sensitive: r.actions.iter().any(|a| a.sensitive),
                    secrets: r.actions.iter().filter_map(|a| a.secret()).collect(),
                });
            }
        }
        buf.filter(|b| b.as_slice() != body)
            .map(|body| WsRewrite { body, rules })
    }

    /// Whether a rule of `phase` accepts the message as far as its matchers need no body, so
    /// `req` and `resp` may come without theirs. When none does, [`Set::apply`] changes and
    /// traces nothing.
    pub fn head_matches(
        &self,
        phase: &str,
        req: &Request,
        resp: &Response,
        in_scope: Option<bool>,
    ) -> bool {
        self.rules(phase)
            .iter()
            .any(|r| r.scope_matches(in_scope) && r.match_head(req, resp))
    }

    /// The number of rules the snapshot runs in a phase.
    pub fn len(&self, phase: &str) -> usize {
        self.rules(phase).len()
    }

    /// Whether the snapshot runs no rule in `phase`.
    pub fn is_empty(&self, phase: &str) -> bool {
        self.len(phase) == 0
    }

    pub(crate) fn rules(&self, phase: &str) -> &[CompiledRule] {
        match phase {
            PHASE_REQUEST => &self.request,
            PHASE_RESPONSE => &self.response,
            PHASE_WS_MESSAGE => &self.ws,
            _ => &[],
        }
    }

    /// The id of each enabled rule left out of the snapshot, with the
    /// reason.
    pub fn load_errors(&self) -> &BTreeMap<i64, Error> {
        &self.load_errors
    }

    /// Records a run-time error of a rule seen outside the engine, such as
    /// the transport failure of a request the rule rewrote.
    pub fn note_error(&self, id: i64, class: &str) {
        self.record_error(id, class);
    }

    pub(crate) fn record_error(&self, id: i64, class: &str) {
        if let Some(log) = &self.errors {
            log.record(id, class);
        }
    }

    /// The keyed fingerprint of a sensitive value, empty without a trace key.
    pub(crate) fn fingerprint(&self, b: &[u8]) -> String {
        trace::fingerprint(&self.trace_key, b)
    }
}

/// The most recent run-time error of a rule. It lives in memory only; the
/// per-exchange trace keeps the history.
#[derive(Debug, Clone, Serialize)]
pub struct LastError {
    pub class: String,
    pub at: Timestamp,
    pub count: i64,
}

/// The last run-time error of each rule. The default value is ready to use.
#[derive(Debug, Default)]
pub struct ErrorLog {
    m: Mutex<HashMap<i64, LastError>>,
}

impl ErrorLog {
    fn lock(&self) -> MutexGuard<'_, HashMap<i64, LastError>> {
        self.m
            .lock()
            // INFALLIBLE: nothing that runs under the lock panics (a map insert/get/remove and
            // `Timestamp::now`), so the lock is never poisoned.
            .expect("rewrite error log lock poisoned")
    }

    fn record(&self, id: i64, class: &str) {
        let mut m = self.lock();
        let count = m.get(&id).map_or(0, |e| e.count) + 1;
        m.insert(
            id,
            LastError {
                class: class.to_owned(),
                at: Timestamp::now(),
                count,
            },
        );
    }

    /// The last error of a rule, `None` when it has none.
    pub fn get(&self, id: i64) -> Option<LastError> {
        self.lock().get(&id).cloned()
    }

    /// Drops the entry of a rule that was edited or deleted.
    pub fn forget(&self, id: i64) {
        self.lock().remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ACTION_SET_HEADER, Action, Header, HeaderMatcher, Input, Matchers};

    /// A message whose head no rule accepts is one [`Set::apply`] leaves alone, and a rule that
    /// only its body keeps from matching does not count as one.
    #[test]
    fn a_head_no_rule_accepts_is_left_alone() {
        let set = |matchers: Matchers| {
            let rule = RewriteRule {
                id: 1,
                name: "r".to_owned(),
                enabled: true,
                phase: PHASE_RESPONSE.to_owned(),
                matchers,
                actions: Some(vec![Action {
                    typ: ACTION_SET_HEADER.to_owned(),
                    name: "X-Rule".to_owned(),
                    value: "1".to_owned(),
                    ..Action::default()
                }]),
                ..RewriteRule::default()
            };
            let set = Set::compile(&[rule], Options::default());
            assert!(set.load_errors().is_empty(), "{:?}", set.load_errors());
            set
        };
        let request = Request {
            method: "GET".to_owned(),
            url: "https://shop.test/cart".parse().expect("url"),
            header: Header::new(),
            body: Vec::new(),
        };
        let response = Response {
            status: 200,
            header: Header::from([("Server".to_owned(), vec![b"nginx".to_vec()])]),
            body: b"the body".to_vec(),
        };
        let any = Matchers::default;
        let header = |name: &str| HeaderMatcher {
            name: name.to_owned(),
            ..HeaderMatcher::default()
        };
        // Matchers, whether the head passes and whether the rule applies.
        for (matchers, head, applies) in [
            (any(), true, true),
            (
                Matchers {
                    host: "*.shop.test".into(),
                    ..any()
                },
                false,
                false,
            ),
            (
                Matchers {
                    host: "shop.test".into(),
                    ..any()
                },
                true,
                true,
            ),
            (
                Matchers {
                    status: vec!["4xx".into()],
                    ..any()
                },
                false,
                false,
            ),
            (
                Matchers {
                    resp_headers: vec![header("Server")],
                    ..any()
                },
                true,
                true,
            ),
            (
                Matchers {
                    resp_headers: vec![header("Via")],
                    ..any()
                },
                false,
                false,
            ),
            (
                Matchers {
                    scope: "in".into(),
                    ..any()
                },
                true,
                true,
            ),
            (
                Matchers {
                    scope: "out".into(),
                    ..any()
                },
                false,
                false,
            ),
            (
                Matchers {
                    resp_body_regex: "the".into(),
                    ..any()
                },
                true,
                true,
            ),
            (
                Matchers {
                    resp_body_regex: "other".into(),
                    ..any()
                },
                true,
                false,
            ),
        ] {
            let s = set(matchers.clone());
            let bare = Response {
                body: Vec::new(),
                ..response.clone()
            };
            let passes = s.head_matches(PHASE_RESPONSE, &request, &bare, Some(true));
            assert_eq!(passes, head, "{matchers:?}");
            let out = s.apply(
                PHASE_RESPONSE,
                Input {
                    request: request.clone(),
                    response: response.clone(),
                    in_scope: Some(true),
                    ..Input::default()
                },
            );
            assert_eq!(out.changed, applies, "{matchers:?}");
            assert!(head || out.lines.is_empty(), "{matchers:?}");
        }
    }
}
