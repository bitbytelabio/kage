//! The scan policy every automated finding (passive and active) passes before it is filed:
//! rules turned off, alert filters that drop a finding or override its severity, the
//! active-scan strength and the confidence a finding needs.

use std::collections::HashSet;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::Confidence;

/// Compiled size limit of a filter's URL regex.
const URL_REGEX_SIZE: usize = 1 << 20;
/// Filters a policy may hold.
const MAX_FILTERS: usize = 256;
/// Longest filter URL regex, in bytes.
const MAX_URL_REGEX: usize = 1024;
/// Rules a policy may disable.
const MAX_DISABLED: usize = 512;

/// Values a policy's `strength` takes.
pub const STRENGTHS: [&str; 3] = ["low", "medium", "high"];
/// Values a policy's `threshold` takes, weakest first.
pub const THRESHOLDS: [&str; 3] = ["tentative", "firm", "certain"];
/// Actions an alert filter takes: drop the finding, or file it with that severity.
pub const FILTER_ACTIONS: [&str; 6] = ["drop", "info", "low", "medium", "high", "critical"];

/// Drops a finding or overrides its severity.
#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
#[serde(default)]
pub struct AlertFilter {
    /// Exact rule id or active check name; empty or `*` matches any.
    pub rule: String,
    /// Regex over the finding's URL; empty matches any.
    pub url: String,
    /// One of [`FILTER_ACTIONS`].
    pub action: String,
}

/// The policy as configured.
#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
#[serde(default)]
pub struct PolicyConfig {
    /// Rule ids (or active check names) whose findings are never filed.
    pub disabled: Vec<String>,
    /// Applied in order; the first match wins.
    pub filters: Vec<AlertFilter>,
    /// Active-scan strength: low, medium or high (default medium).
    pub strength: String,
    /// Least confidence filed: tentative, firm or certain (default tentative).
    pub threshold: String,
}

/// A [`PolicyConfig`] checked and compiled.
#[derive(Debug)]
pub struct ScanPolicy {
    disabled: HashSet<String>,
    /// (rule or `*`, URL regex, action) in order.
    filters: Vec<(String, Option<Regex>, String)>,
    /// One of [`STRENGTHS`].
    pub strength: String,
    /// The least confidence a finding needs.
    pub threshold: Confidence,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self::build(&PolicyConfig::default()).expect("the default scan policy is valid")
    }
}

impl PolicyConfig {
    /// Checks what an edit may store: the filter, disabled-rule and URL-regex limits, the
    /// filter actions and URL regexes, and the strength and threshold values. The error
    /// names the bad part (`scan filter 1: url: …`).
    pub fn validate(&self) -> Result<(), String> {
        if self.filters.len() > MAX_FILTERS {
            return Err(format!("at most {MAX_FILTERS} scan filters"));
        }
        if self.disabled.len() > MAX_DISABLED {
            return Err(format!("at most {MAX_DISABLED} disabled rules"));
        }
        if let Some(i) = self
            .filters
            .iter()
            .position(|f| f.url.len() > MAX_URL_REGEX)
        {
            return Err(format!(
                "scan filter {i}: url: at most {MAX_URL_REGEX} bytes"
            ));
        }
        if !self.strength.is_empty() && !STRENGTHS.contains(&self.strength.as_str()) {
            return Err(format!(
                "strength must be low, medium or high, got {:?}",
                self.strength
            ));
        }
        if !self.threshold.is_empty() && Confidence::parse(&self.threshold).is_none() {
            return Err(format!(
                "threshold must be tentative, firm or certain, got {:?}",
                self.threshold
            ));
        }
        ScanPolicy::build(self).map(|_| ())
    }
}

impl ScanPolicy {
    /// Compiles `c`, refusing only a filter whose action or URL regex is bad; the error
    /// names it (`scan filter 1: url: …`). An unknown strength reads as `medium` and an
    /// unknown threshold as `tentative`, so a hand-edited config keeps its rules and
    /// filters. Edits go through [`PolicyConfig::validate`] first.
    pub fn build(c: &PolicyConfig) -> Result<Self, String> {
        let mut filters = Vec::with_capacity(c.filters.len());
        for (i, f) in c.filters.iter().enumerate() {
            if !FILTER_ACTIONS.contains(&f.action.as_str()) {
                return Err(format!(
                    "scan filter {i}: action must be one of {FILTER_ACTIONS:?}"
                ));
            }
            let re = if f.url.is_empty() {
                None
            } else {
                Some(
                    RegexBuilder::new(&f.url)
                        .size_limit(URL_REGEX_SIZE)
                        .build()
                        .map_err(|e| format!("scan filter {i}: url: {e}"))?,
                )
            };
            let rule = if f.rule.is_empty() {
                "*"
            } else {
                f.rule.as_str()
            };
            filters.push((rule.to_owned(), re, f.action.clone()));
        }
        let strength = if STRENGTHS.contains(&c.strength.as_str()) {
            c.strength.as_str()
        } else {
            "medium"
        };
        Ok(Self {
            disabled: c.disabled.iter().cloned().collect(),
            filters,
            strength: strength.to_owned(),
            threshold: Confidence::parse(&c.threshold).unwrap_or(Confidence::Tentative),
        })
    }

    /// The policy as configured, defaults filled in and disabled rules sorted.
    pub fn effective(&self) -> PolicyConfig {
        let mut disabled: Vec<String> = self.disabled.iter().cloned().collect();
        disabled.sort();
        PolicyConfig {
            disabled,
            filters: self
                .filters
                .iter()
                .map(|(rule, re, action)| AlertFilter {
                    rule: rule.clone(),
                    url: re
                        .as_ref()
                        .map(|r| r.as_str().to_owned())
                        .unwrap_or_default(),
                    action: action.clone(),
                })
                .collect(),
            strength: self.strength.clone(),
            threshold: self.threshold.as_str().to_owned(),
        }
    }

    /// Whether `rule` (or active check) is turned off.
    pub fn disabled(&self, rule: &str) -> bool {
        self.disabled.contains(rule)
    }

    /// The severity a finding of `rule` (filed by active `check`, if any) at `url` is filed
    /// with, or `None` when the policy drops it. A rule id matches the finding's rule or its
    /// check; the first matching filter wins. `bypass_disabled` files even a disabled rule's
    /// finding (one filed on purpose, by hand or by an agent).
    pub fn apply(
        &self,
        rule: &str,
        check: Option<&str>,
        url: &str,
        severity: &str,
        bypass_disabled: bool,
    ) -> Option<String> {
        let names = |r: &str| r == rule || check == Some(r);
        if !bypass_disabled && self.disabled.iter().any(|r| names(r)) {
            return None;
        }
        let hit = self.filters.iter().find(|(r, re, _)| {
            (r == "*" || names(r)) && re.as_ref().is_none_or(|re| re.is_match(url))
        });
        match hit {
            Some((_, _, action)) if action == "drop" => None,
            Some((_, _, action)) => Some(action.clone()),
            None => Some(severity.to_owned()),
        }
    }

    /// Whether a finding of `confidence` (unknown: firm) meets the threshold.
    pub fn passes(&self, confidence: &str) -> bool {
        Confidence::parse(confidence).unwrap_or(Confidence::Firm) >= self.threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(rule: &str, url: &str, action: &str) -> AlertFilter {
        AlertFilter {
            rule: rule.to_owned(),
            url: url.to_owned(),
            action: action.to_owned(),
        }
    }

    fn policy(c: PolicyConfig) -> ScanPolicy {
        ScanPolicy::build(&c).expect("valid policy")
    }

    #[test]
    fn validate_rejects_bad_parts() {
        let bad = |c: PolicyConfig| c.validate().expect_err("policy must be rejected");
        assert_eq!(
            bad(PolicyConfig {
                filters: vec![filter("", "", "false_positive")],
                ..PolicyConfig::default()
            }),
            "scan filter 0: action must be one of [\"drop\", \"info\", \"low\", \"medium\", \"high\", \"critical\"]"
        );
        assert!(
            bad(PolicyConfig {
                filters: vec![filter("", "(", "drop")],
                ..PolicyConfig::default()
            })
            .starts_with("scan filter 0: url:")
        );
        assert_eq!(
            bad(PolicyConfig {
                strength: "max".into(),
                ..PolicyConfig::default()
            }),
            "strength must be low, medium or high, got \"max\""
        );
        assert_eq!(
            bad(PolicyConfig {
                threshold: "sure".into(),
                ..PolicyConfig::default()
            }),
            "threshold must be tentative, firm or certain, got \"sure\""
        );
        assert_eq!(
            bad(PolicyConfig {
                filters: vec![filter("*", "", "drop"); MAX_FILTERS + 1],
                ..PolicyConfig::default()
            }),
            "at most 256 scan filters"
        );
        assert_eq!(
            bad(PolicyConfig {
                filters: vec![filter("*", &"a".repeat(MAX_URL_REGEX + 1), "drop")],
                ..PolicyConfig::default()
            }),
            "scan filter 0: url: at most 1024 bytes"
        );
    }

    #[test]
    fn build_reads_unknown_strength_and_threshold_as_defaults() {
        let p = policy(PolicyConfig {
            strength: "max".into(),
            threshold: "sure".into(),
            disabled: vec!["csp".into()],
            ..PolicyConfig::default()
        });
        assert_eq!(p.strength, "medium");
        assert_eq!(p.threshold, Confidence::Tentative);
        assert!(p.disabled("csp"));
    }

    #[test]
    fn bad_filters_are_refused_with_their_index() {
        let bad_re = ScanPolicy::build(&PolicyConfig {
            filters: vec![filter("*", "", "drop"), filter("*", "(", "drop")],
            ..PolicyConfig::default()
        })
        .expect_err("unbalanced regex");
        assert!(bad_re.contains("filter 1"), "{bad_re}");
    }

    #[test]
    fn disabled_rules_and_filters() {
        let p = policy(PolicyConfig {
            disabled: vec!["sqli".into()],
            filters: vec![
                filter("*", "^https://cdn\\.", "drop"),
                filter("xss-reflected", "", "low"),
            ],
            ..PolicyConfig::default()
        });
        assert_eq!(
            p.apply("sqli-error", Some("sqli"), "https://a.test/", "high", false),
            None
        );
        assert_eq!(
            p.apply("xss-reflected", None, "https://cdn.a.test/x", "high", false),
            None
        );
        assert_eq!(
            p.apply(
                "xss-reflected",
                Some("xss"),
                "https://a.test/",
                "high",
                false
            )
            .as_deref(),
            Some("low")
        );
        assert_eq!(
            p.apply("csp-missing", None, "https://a.test/", "info", false)
                .as_deref(),
            Some("info")
        );
    }

    #[test]
    fn disabled_rules_drop_unless_bypassed() {
        let p = policy(PolicyConfig {
            disabled: vec!["csp".to_owned()],
            ..PolicyConfig::default()
        });
        assert!(p.disabled("csp"));
        assert_eq!(
            p.apply("csp", None, "https://a.test/", "medium", false),
            None
        );
        assert_eq!(
            p.apply("csp", None, "https://a.test/", "medium", true)
                .as_deref(),
            Some("medium")
        );
        assert!(
            p.apply("hsts", None, "https://a.test/", "medium", false)
                .is_some()
        );
    }

    #[test]
    fn first_matching_filter_wins() {
        let p = policy(PolicyConfig {
            filters: vec![
                filter("*", "^https://cdn\\.", "drop"),
                filter("csp", "", "high"),
                filter("*", "", "info"),
            ],
            ..PolicyConfig::default()
        });
        assert_eq!(
            p.apply("csp", None, "https://cdn.test/x", "low", false),
            None
        );
        assert_eq!(
            p.apply("csp", None, "https://a.test/", "low", false)
                .as_deref(),
            Some("high")
        );
        assert_eq!(
            p.apply("hsts", None, "https://a.test/", "low", false)
                .as_deref(),
            Some("info")
        );
    }

    #[test]
    fn threshold_and_defaults() {
        let p = policy(PolicyConfig {
            threshold: "firm".into(),
            ..PolicyConfig::default()
        });
        assert!(!p.passes("tentative"));
        assert!(p.passes("certain"));
        assert!(p.passes(""));
        let d = ScanPolicy::default().effective();
        assert_eq!(
            (d.strength.as_str(), d.threshold.as_str()),
            ("medium", "tentative")
        );
    }

    #[test]
    fn effective_round_trips() {
        let c = PolicyConfig {
            disabled: vec!["b".into(), "a".into()],
            filters: vec![filter("", "^https://x\\.", "low")],
            strength: "high".into(),
            threshold: "certain".into(),
        };
        let e = policy(c).effective();
        assert_eq!(e.disabled, ["a", "b"]);
        assert_eq!(e.filters, [filter("*", "^https://x\\.", "low")]);
        assert_eq!(policy(e.clone()).effective(), e);
    }
}
