//! The compiled snapshot of the enabled rules and the run-time error log.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::rule::{CompiledRule, PHASE_REQUEST, RewriteRule, compile_rule};
use crate::{Error, trace};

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
    load_errors: BTreeMap<i64, Error>,
    trace_key: Vec<u8>,
    errors: Option<Arc<ErrorLog>>,
}

impl Set {
    /// The snapshot of the enabled rules. An enabled rule that fails
    /// validation is left out and reported by [`Set::load_errors`].
    pub fn compile(rules: &[RewriteRule], opts: Options) -> Set {
        let mut s = Set {
            request: Vec::new(),
            response: Vec::new(),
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
                Ok(c) => s.response.push(c),
            }
        }
        s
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
        if phase == PHASE_REQUEST {
            &self.request
        } else {
            &self.response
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
    pub at: DateTime<Utc>,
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
            // `Utc::now`), so the lock is never poisoned.
            .expect("rewrite error log lock poisoned")
    }

    fn record(&self, id: i64, class: &str) {
        let mut m = self.lock();
        let count = m.get(&id).map_or(0, |e| e.count) + 1;
        m.insert(
            id,
            LastError {
                class: class.to_owned(),
                at: Utc::now(),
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
