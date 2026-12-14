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
        {
            let f = mgr.file.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = mgr.install_locked(&f) {
                warn!(err = %e, "[kaged] scope rules invalid; scope unset");
                let _ = mgr.traffic.set_scope(None);
            }
        }
        mgr
    }

    fn parse_rules(file: &ScopeFile) -> Result<Option<ScopeRules>, CallError> {
        let rules = ScopeRules::parse(file).map_err(|errs| {
            CallError::usage(
                errs.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        Ok((!file.include.is_empty() || !file.exclude.is_empty()).then_some(rules))
    }

    fn install_locked(&self, file: &ScopeFile) -> Result<i64, CallError> {
        let rules = Self::parse_rules(file)?;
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
        let epoch = {
            let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if f.locked {
                return Err(CallError::new(
                    "scope_locked",
                    "scope.toml is locked by the operator (locked = true)",
                    4,
                ));
            }
            let mut next = f.clone();
            let v = match list {
                RuleList::Include => &mut next.include,
                RuleList::Exclude => &mut next.exclude,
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
            Self::parse_rules(&next)?;
            let raw =
                toml::to_string_pretty(&next).map_err(|e| CallError::runtime(e.to_string()))?;
            kage_rpc::paths::write_atomic_0600(&self.path, raw.as_bytes())
                .map_err(|e| CallError::runtime(format!("write scope.toml: {e}")))?;
            let epoch = self.install_locked(&next)?;
            *f = next;
            epoch
        };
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
        let epoch = {
            let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if f.locked {
                return Err(CallError::new(
                    "scope_locked",
                    "scope.toml is locked by the operator (locked = true)",
                    4,
                ));
            }
            let mut next = f.clone();
            next.enforce = on;
            Self::parse_rules(&next)?;
            let raw =
                toml::to_string_pretty(&next).map_err(|e| CallError::runtime(e.to_string()))?;
            kage_rpc::paths::write_atomic_0600(&self.path, raw.as_bytes())
                .map_err(|e| CallError::runtime(format!("write scope.toml: {e}")))?;
            let epoch = self.install_locked(&next)?;
            *f = next;
            epoch
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    fn open_traffic(name: &str) -> (PathBuf, Arc<Traffic>) {
        let dir = std::env::temp_dir().join(format!("kage-scope-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let traffic =
            Traffic::open(&dir, kage_proxy::TrafficOptions::new("127.0.0.1:0")).expect("traffic");
        (dir, traffic)
    }

    #[test]
    fn failed_write_leaves_in_memory_state_unchanged() {
        let (dir, traffic) = open_traffic("write-fail");
        let missing = dir.join("no-such-subdir").join("scope.toml");
        let mgr = ScopeMgr::load(missing, Arc::clone(&traffic));

        assert!(mgr.edit(RuleList::Include, "a.example", true, "s").is_err());
        assert!(
            mgr.file().include.is_empty(),
            "in-memory rules must stay clean"
        );
        assert!(traffic.scope().is_none(), "proxy scope must stay unset");

        assert!(mgr.set_enforce(true, "s").is_err());
        assert!(!mgr.file().enforce, "in-memory enforce must stay false");

        let _ = traffic.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_edits_keep_disk_memory_and_proxy_in_sync() {
        let (dir, traffic) = open_traffic("concurrent");
        let path = dir.join("scope.toml");
        let mgr = ScopeMgr::load(path.clone(), Arc::clone(&traffic));

        std::thread::scope(|s| {
            for i in 0..12 {
                let mgr = &mgr;
                s.spawn(move || {
                    mgr.edit(RuleList::Include, &format!("h{i}.example"), true, "s")
                        .expect("edit");
                });
            }
        });

        let disk: ScopeFile =
            toml::from_str(&std::fs::read_to_string(&path).expect("read")).expect("parse");
        let mem = mgr.file();
        assert_eq!(disk.include.len(), 12);
        assert_eq!(disk, mem);
        let rules = mgr.rules();
        for i in 0..12 {
            assert!(
                rules.url_in(&format!("https://h{i}.example/")),
                "installed rules missing h{i}.example"
            );
        }

        let _ = traffic.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
