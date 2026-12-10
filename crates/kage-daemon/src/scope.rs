//! `<data>/scope.toml`: the scope view rules, their edits and audit.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kage_proxy::Traffic;
use kage_scope::{ScopeFile, ScopeRules};
use kage_script::CallError;
use tracing::warn;

pub(crate) struct ScopeMgr {
    path: PathBuf,
    file: Mutex<ScopeFile>,
    traffic: Arc<Traffic>,
}

/// Which list a rule goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleList {
    Include,
    Exclude,
}

impl ScopeMgr {
    /// Loads `scope.toml` (missing = no rules) and installs it on `traffic`.
    pub(crate) fn load(path: PathBuf, traffic: Arc<Traffic>) -> Self {
        let file = match std::fs::read_to_string(&path) {
            Ok(raw) => toml::from_str::<ScopeFile>(&raw).unwrap_or_else(|e| {
                warn!(err = %e, path = %path.display(), "[kaged] scope.toml unreadable; scope unset");
                ScopeFile::default()
            }),
            Err(_) => ScopeFile::default(),
        };
        let mgr = Self {
            path,
            file: Mutex::new(file),
            traffic,
        };
        if let Err(e) = mgr.install() {
            warn!(err = %e, "[kaged] scope rules invalid; scope unset");
            let _ = mgr.traffic.set_scope(None);
        }
        mgr
    }

    fn install(&self) -> Result<i64, CallError> {
        let file = self.file.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let rules = ScopeRules::parse(&file).map_err(|errs| {
            CallError::usage(
                errs.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        let rules = (!file.include.is_empty() || !file.exclude.is_empty()).then_some(rules);
        self.traffic
            .set_scope(rules)
            .map_err(|e| CallError::runtime(e.to_string()))
    }

    pub(crate) fn file(&self) -> ScopeFile {
        self.file.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The compiled rules the proxy holds (no re-parse per call); empty when unset.
    pub(crate) fn rules(&self) -> ScopeRules {
        self.traffic.scope().map(|(r, _)| r).unwrap_or_default()
    }

    pub(crate) fn epoch(&self) -> i64 {
        self.traffic.scope().map_or(0, |(_, e)| e)
    }

    /// Adds (`add = true`) or removes a rule, persists the file, rebuilds the view and audits.
    /// Returns the new epoch.
    pub(crate) fn edit(
        &self,
        list: RuleList,
        rule: &str,
        add: bool,
        session: &str,
    ) -> Result<i64, CallError> {
        let rule = rule.trim();
        if add {
            ScopeRules::validate(rule).map_err(|e| CallError::usage(e.to_string()))?;
        }
        {
            let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if f.locked {
                return Err(CallError::new(
                    "scope_locked",
                    "scope.toml is locked by the operator (locked = true)",
                    4,
                ));
            }
            let v = match list {
                RuleList::Include => &mut f.include,
                RuleList::Exclude => &mut f.exclude,
            };
            if add {
                if !v.iter().any(|r| r == rule) {
                    v.push(rule.to_owned());
                }
            } else {
                let before = v.len();
                v.retain(|r| r != rule);
                if v.len() == before {
                    return Err(CallError::not_found(format!("no scope rule {rule:?}")));
                }
            }
            let raw = toml::to_string_pretty(&*f).map_err(|e| CallError::runtime(e.to_string()))?;
            kage_rpc::paths::write_atomic_0600(&self.path, raw.as_bytes())
                .map_err(|e| CallError::runtime(format!("write scope.toml: {e}")))?;
        }
        let epoch = self.install()?;
        let action = match (add, list) {
            (true, RuleList::Include) => "add-include",
            (true, RuleList::Exclude) => "add-exclude",
            (false, RuleList::Include) => "rm-include",
            (false, RuleList::Exclude) => "rm-exclude",
        };
        self.traffic
            .append_scope_audit(session, action, rule, epoch)
            .map_err(|e| CallError::runtime(e.to_string()))?;
        Ok(epoch)
    }
}

impl ScopeMgr {
    /// Turns agent egress enforcement on or off (operator lock respected, audited).
    pub(crate) fn set_enforce(&self, on: bool, session: &str) -> Result<i64, CallError> {
        {
            let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if f.locked {
                return Err(CallError::new(
                    "scope_locked",
                    "scope.toml is locked by the operator (locked = true)",
                    4,
                ));
            }
            f.enforce = on;
            let raw = toml::to_string_pretty(&*f).map_err(|e| CallError::runtime(e.to_string()))?;
            kage_rpc::paths::write_atomic_0600(&self.path, raw.as_bytes())
                .map_err(|e| CallError::runtime(format!("write scope.toml: {e}")))?;
        }
        let epoch = self.epoch();
        self.traffic
            .append_scope_audit(
                session,
                if on { "enforce-on" } else { "enforce-off" },
                "",
                epoch,
            )
            .map_err(|e| CallError::runtime(e.to_string()))?;
        Ok(epoch)
    }
}
