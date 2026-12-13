//! Findings as SARIF 2.1.0, with CWE tags, GitHub's `security-severity` and remediation, for
//! code-scanning tools.

use std::collections::HashMap;

use serde_json::{Value, json};

/// One finding as [`sarif`] reads it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SarifFinding<'a> {
    pub id: i64,
    /// The rule id; empty or `agent` (a hand-filed finding) gives the finding its own rule.
    pub rule: &'a str,
    pub title: &'a str,
    pub detail: &'a str,
    pub evidence: &'a str,
    pub remediation: &'a str,
    /// critical, high, medium, low or info.
    pub severity: &'a str,
    pub confidence: &'a str,
    pub state: &'a str,
    pub url: &'a str,
    pub host: &'a str,
    /// The exchange the finding was seen in.
    pub exchange: &'a str,
    /// CWE ids (`"79"`); anything but digits is left out.
    pub cwe: &'a [&'a str],
}

fn cwe_url(c: &str) -> String {
    format!("https://cwe.mitre.org/data/definitions/{c}.html")
}

/// SARIF level and GitHub's `security-severity` of a severity.
pub fn sarif_level(sev: &str) -> (&'static str, &'static str) {
    match sev {
        "critical" => ("error", "9.5"),
        "high" => ("error", "8.0"),
        "medium" => ("warning", "5.5"),
        "low" => ("note", "3.0"),
        _ => ("note", "0.0"),
    }
}

/// The SARIF rule of a finding: hand-filed ones (rule `agent`) each get their own.
fn rule_id(f: &SarifFinding<'_>) -> String {
    if f.rule == "agent" || f.rule.is_empty() {
        format!("agent/{}", f.id)
    } else {
        f.rule.to_owned()
    }
}

/// `findings` as a SARIF 2.1.0 log of one run by `tool` (its `version` and `info_uri`), one
/// rule per distinct rule id (the first finding of a rule describes it).
pub fn sarif(findings: &[SarifFinding<'_>], tool: &str, version: &str, info_uri: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut results = Vec::with_capacity(findings.len());
    for f in findings {
        let cwes: Vec<&str> = f
            .cwe
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
            .collect();
        let id = rule_id(f);
        let at = *index.entry(id.clone()).or_insert_with(|| {
            let tags: Vec<String> = std::iter::once("security".to_owned())
                .chain(cwes.iter().map(|c| format!("external/cwe/cwe-{c}")))
                .collect();
            let mut rule = json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": if f.detail.is_empty() { f.title } else { f.detail }},
                "properties": {"tags": tags, "security-severity": sarif_level(f.severity).1},
            });
            if !f.remediation.is_empty() {
                rule["help"] = json!({"text": f.remediation});
            }
            if let Some(c) = cwes.first() {
                rule["helpUri"] = json!(cwe_url(c));
            }
            rules.push(rule);
            rules.len() - 1
        });
        let (level, score) = sarif_level(f.severity);
        let mut r = json!({
            "ruleId": id,
            "ruleIndex": at,
            "level": level,
            "message": {"text": format!("{}\n{}", f.title, f.evidence).trim()},
            "partialFingerprints": {"kageIssue": f.id.to_string()},
            "properties": {
                "severity": f.severity,
                "confidence": f.confidence,
                "security-severity": score,
                "state": f.state,
                "exchange": f.exchange,
                "host": f.host,
            },
        });
        if !f.url.is_empty() {
            r["locations"] = json!([{"physicalLocation": {"artifactLocation": {"uri": f.url}}}]);
        }
        results.push(r);
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool,
                "version": version,
                "informationUri": info_uri,
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CWE_79: &[&str] = &["79"];

    fn finding<'a>(id: i64, rule: &'a str, sev: &'a str, cwe: &'a [&'a str]) -> SarifFinding<'a> {
        SarifFinding {
            id,
            rule,
            severity: sev,
            confidence: "firm",
            title: "<t>|x",
            url: "https://h/a?b=1",
            cwe,
            remediation: "fix it",
            evidence: "<script>",
            state: "new",
            ..SarifFinding::default()
        }
    }

    fn log(findings: &[SarifFinding<'_>]) -> Value {
        sarif(
            findings,
            "kage",
            "1.0.0",
            "https://github.com/bitbytelabio/kage",
        )
    }

    #[test]
    fn sarif_has_rules_cwe_tags_and_levels() {
        let v = log(&[
            finding(1, "r1", "high", CWE_79),
            finding(2, "r2", "low", &[]),
            finding(3, "r3", "high", CWE_79),
        ]);
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "kage");
        assert_eq!(run["tool"]["driver"]["version"], "1.0.0");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0]["properties"]["tags"],
            json!(["security", "external/cwe/cwe-79"])
        );
        assert_eq!(
            rules[0]["helpUri"],
            "https://cwe.mitre.org/data/definitions/79.html"
        );
        assert!(rules[1].get("helpUri").is_none());
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][1]["level"], "note");
        assert_eq!(run["results"][2]["ruleIndex"], 2);
        assert_eq!(run["results"][0]["message"]["text"], "<t>|x\n<script>");
    }

    #[test]
    fn findings_of_one_rule_share_it() {
        let v = log(&[
            finding(1, "xss", "high", CWE_79),
            finding(2, "xss", "high", CWE_79),
        ]);
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(run["results"][1]["ruleIndex"], 0);
    }

    #[test]
    fn sarif_agent_findings_keep_their_own_rule() {
        let a = finding(1, "agent", "high", CWE_79);
        let mut b = finding(2, "agent", "low", &[]);
        b.url = "";
        b.remediation = "";
        let v = log(&[a, b]);
        let run = &v["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "agent/1");
        assert_eq!(rules[1]["id"], "agent/2");
        assert!(rules[1].get("help").is_none());
        assert!(run["results"][1].get("locations").is_none());
        assert_eq!(run["results"][1]["ruleIndex"], 1);
    }

    #[test]
    fn non_numeric_cwes_are_left_out() {
        let f = finding(1, "r", "medium", &["79|x](javascript:1)", " 20 "]);
        let v = log(&[f]);
        let rule = &v["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(
            rule["properties"]["tags"],
            json!(["security", "external/cwe/cwe-20"])
        );
        assert_eq!(
            rule["helpUri"],
            "https://cwe.mitre.org/data/definitions/20.html"
        );
    }
}
