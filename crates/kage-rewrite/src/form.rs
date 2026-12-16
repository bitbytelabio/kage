//! The match-and-replace form: rules of the common shape (one action, simple conditions) as
//! editable fields, the rule JSON a form saves as, one-line summaries of actions and
//! conditions, priority renumbering, and preset rules. Rules the form cannot show are edited
//! as JSON.

use serde_json::{Map, Value, json};

use crate::{Action, HeaderMatcher, Matchers, RewriteRule};

/// The phases a form offers: label and value.
pub const PHASES: [(&str, &str); 3] = [
    ("Request", "request"),
    ("Response", "response"),
    ("WebSocket", "ws_message"),
];

/// The request-phase action types a form offers: label and value.
pub const REQUEST_TYPES: &[(&str, &str)] = &[
    ("Replace in header", "replace_header"),
    ("Add header", "add_header"),
    ("Set header", "set_header"),
    ("Remove header", "delete_header"),
    ("Replace in body", "replace_body"),
    ("Replace in URL", "replace_url"),
    ("Replace in first line", "replace_first_line"),
    ("Set body", "set_body"),
    ("Set method", "set_method"),
    ("Set path and query", "set_path_query"),
    ("Respond locally (map local)", "respond"),
    ("Send to another origin (map remote)", "set_target"),
];

/// The response-phase action types a form offers: label and value.
pub const RESPONSE_TYPES: &[(&str, &str)] = &[
    ("Replace in header", "replace_header"),
    ("Add header", "add_header"),
    ("Set header", "set_header"),
    ("Remove header", "delete_header"),
    ("Replace in body", "replace_body"),
    ("Replace in status line", "replace_status_line"),
    ("Set body", "set_body"),
    ("Set status", "set_status"),
];

/// Presets: rules the JSON editor opens with (saved as new rules), by label.
pub const PRESETS: &[(&str, &str)] = &[
    (
        "Strip CSP",
        r#"{"name": "Strip CSP", "enabled": true, "phase": "response", "matchers": {}, "actions": [{"type": "delete_header", "name": "Content-Security-Policy"}, {"type": "delete_header", "name": "Content-Security-Policy-Report-Only"}]}"#,
    ),
    (
        "Strip HSTS",
        r#"{"name": "Strip HSTS", "enabled": true, "phase": "response", "matchers": {}, "actions": [{"type": "delete_header", "name": "Strict-Transport-Security"}]}"#,
    ),
    (
        "Set User-Agent",
        r#"{"name": "Set User-Agent", "enabled": true, "phase": "request", "matchers": {}, "actions": [{"type": "set_header", "name": "User-Agent", "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}]}"#,
    ),
    (
        "Rewrite Host header",
        r#"{"name": "Rewrite Host header", "enabled": false, "phase": "request", "matchers": {"host": "foo.example.org"}, "actions": [{"type": "set_header", "name": "Host", "value": "bar.example.org"}]}"#,
    ),
    (
        "Disable caching",
        r#"{"name": "Disable caching", "enabled": true, "phase": "request", "matchers": {}, "actions": [{"type": "delete_header", "name": "If-None-Match"}, {"type": "delete_header", "name": "If-Modified-Since"}, {"type": "set_header", "name": "Cache-Control", "value": "no-cache"}]}"#,
    ),
    (
        "Unhide hidden inputs",
        r#"{"name": "Unhide hidden inputs", "enabled": true, "phase": "response", "matchers": {"resp_headers": [{"name": "Content-Type", "value_regex": "html"}]}, "actions": [{"type": "replace_body", "regex": "type=[\"']hidden[\"']", "value": "type=\"text\""}]}"#,
    ),
    (
        "Map local (template)",
        r#"{"name": "Map local", "enabled": false, "phase": "request", "matchers": {"host": "example.com", "url_regex": "^/path$"}, "actions": [{"type": "respond", "value": "{\"status\": 200, \"headers\": [[\"Content-Type\", \"text/plain\"]], \"body_b64\": \"aGVsbG8K\"}"}]}"#,
    ),
    (
        "Map remote (template)",
        r#"{"name": "Map remote", "enabled": false, "phase": "request", "matchers": {"host": "example.com"}, "actions": [{"type": "set_target", "value": "https://staging.example.com"}]}"#,
    ),
];

/// The WebSocket-message action types a form offers: label and value.
pub const WS_TYPES: &[(&str, &str)] = &[("Replace in message", "replace_body")];

/// The scope conditions a form offers: label and value.
pub const SCOPES: [(&str, &str); 3] = [("Any", ""), ("In scope", "in"), ("Out of scope", "out")];
/// The WebSocket directions a form offers: label and value.
pub const DIRECTIONS: [(&str, &str); 3] =
    [("Both", ""), ("To server", "c2s"), ("To client", "s2c")];

/// The action types of `phase` ([`REQUEST_TYPES`] for an unknown phase).
pub fn types_of(phase: &str) -> &'static [(&'static str, &'static str)] {
    match phase {
        "response" => RESPONSE_TYPES,
        "ws_message" => WS_TYPES,
        _ => REQUEST_TYPES,
    }
}

/// Whether action type `kind` edits a header (has a header name).
pub fn is_header(kind: &str) -> bool {
    matches!(
        kind,
        "replace_header" | "add_header" | "set_header" | "delete_header"
    )
}

/// Whether action type `kind` is a `replace_*` (has a pattern).
pub fn is_replace(kind: &str) -> bool {
    kind.starts_with("replace_")
}

/// Header matcher lines: `Name` (present) or `Name: regex` (a value matches).
pub fn header_matchers(text: &str) -> Vec<HeaderMatcher> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once(':') {
            Some((name, re)) if !re.trim().is_empty() => HeaderMatcher {
                name: name.trim().to_owned(),
                value_regex: re.trim().to_owned(),
            },
            Some((name, _)) => HeaderMatcher {
                name: name.trim().to_owned(),
                value_regex: String::new(),
            },
            None => HeaderMatcher {
                name: l.to_owned(),
                value_regex: String::new(),
            },
        })
        .collect()
}

/// `matchers` as the lines [`header_matchers`] reads.
pub fn header_lines(matchers: &[HeaderMatcher]) -> String {
    matchers
        .iter()
        .map(|m| {
            if m.value_regex.is_empty() {
                m.name.clone()
            } else {
                format!("{}: {}", m.name, m.value_regex)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A `respond` action's value: `{"status", "headers": [[name, value]], "body_b64"}`. A status
/// that is not a number is 200; header lines without a `:` are dropped.
pub fn respond_value(status: &str, headers: &str, body_b64: &str) -> String {
    let headers: Vec<[&str; 2]> = headers
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| [k.trim(), v.trim()])
        .collect();
    json!({
        "status": status.trim().parse::<u16>().unwrap_or(200),
        "headers": headers,
        "body_b64": body_b64,
    })
    .to_string()
}

/// What the form edits: one action and the simple conditions.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleForm {
    /// The rule name; an empty one saves as the phase and action type.
    pub name: String,
    /// A [`PHASES`] value.
    pub phase: &'static str,
    /// The action type: a value in [`types_of`] for `phase`.
    pub kind: &'static str,
    /// Header actions: the header name.
    pub header: String,
    /// `replace_*` actions: the pattern.
    pub pattern: String,
    /// The new value or replacement; a `respond` action's [`respond_value`].
    pub value: String,
    /// The pattern is a regex (else literal text).
    pub regex: bool,
    /// A [`SCOPES`] value.
    pub scope: &'static str,
    /// Host name: exact, or `*.suffix`.
    pub host: String,
    /// Request and WebSocket phases: the methods.
    pub methods: Vec<String>,
    /// Response phase: `"404"` or `"4xx"`, any of.
    pub status: Vec<String>,
    /// Matched against the request target (path and query).
    pub url_regex: String,
    /// WebSocket phase: a [`DIRECTIONS`] value.
    pub direction: &'static str,
    /// The rule runs.
    pub enabled: bool,
    /// The operator's note.
    pub note: String,
    /// The value stays out of the API and the trace.
    pub sensitive: bool,
    /// Request header matcher lines (see [`header_matchers`]); not in the WebSocket phase.
    pub req_headers: String,
    /// Request body regex; not in the WebSocket phase.
    pub body_regex: String,
    /// Response phase: response header matcher lines.
    pub resp_headers: String,
    /// Response phase: response body regex.
    pub resp_body_regex: String,
}

/// The label of `value` in `table`, `""` when it has none.
pub fn label_of(table: &[(&'static str, &'static str)], value: &str) -> &'static str {
    table
        .iter()
        .find(|(_, v)| *v == value)
        .map_or("", |(l, _)| l)
}

fn static_of(table: &[(&'static str, &'static str)], value: &str) -> Option<&'static str> {
    table.iter().find(|(_, v)| *v == value).map(|(_, v)| *v)
}

/// The rule JSON (`rewrite.add` / `rewrite.set` `rule`) of `form`. Conditions the phase does
/// not use are left out.
pub fn rule_json(form: &RuleForm, priority: i64) -> Value {
    let mut action = Map::new();
    action.insert("type".into(), json!(form.kind));
    if is_header(form.kind) {
        action.insert("name".into(), json!(form.header));
    }
    if is_replace(form.kind) {
        action.insert("regex".into(), json!(form.pattern));
        if !form.regex {
            action.insert("literal".into(), json!(true));
        }
    }
    if form.kind != "delete_header" {
        action.insert("value".into(), json!(form.value));
    }
    if form.sensitive {
        action.insert("sensitive".into(), json!(true));
    }
    let mut matchers = Map::new();
    let req_headers = header_matchers(&form.req_headers);
    if form.phase != "ws_message" && !req_headers.is_empty() {
        matchers.insert("headers".into(), json!(req_headers));
    }
    if form.phase != "ws_message" && !form.body_regex.is_empty() {
        matchers.insert("body_regex".into(), json!(form.body_regex));
    }
    let resp_headers = header_matchers(&form.resp_headers);
    if form.phase == "response" && !resp_headers.is_empty() {
        matchers.insert("resp_headers".into(), json!(resp_headers));
    }
    if form.phase == "response" && !form.resp_body_regex.is_empty() {
        matchers.insert("resp_body_regex".into(), json!(form.resp_body_regex));
    }
    if !form.scope.is_empty() {
        matchers.insert("scope".into(), json!(form.scope));
    }
    if !form.host.is_empty() {
        matchers.insert("host".into(), json!(form.host));
    }
    if form.phase != "response" && !form.methods.is_empty() {
        matchers.insert("methods".into(), json!(form.methods));
    }
    if form.phase == "response" && !form.status.is_empty() {
        matchers.insert("status".into(), json!(form.status));
    }
    if !form.url_regex.is_empty() {
        matchers.insert("url_regex".into(), json!(form.url_regex));
    }
    if form.phase == "ws_message" && !form.direction.is_empty() {
        matchers.insert("direction".into(), json!(form.direction));
    }
    let name = if form.name.trim().is_empty() {
        format!(
            "{} {}",
            label_of(&PHASES, form.phase),
            label_of(types_of(form.phase), form.kind).to_lowercase()
        )
    } else {
        form.name.trim().to_owned()
    };
    json!({
        "name": name,
        "enabled": form.enabled,
        "phase": form.phase,
        "priority": priority,
        "matchers": matchers,
        "actions": [action],
        "note": form.note,
    })
}

/// The form of `rule` when the form can show all of it.
pub fn form_of(rule: &RewriteRule) -> Option<RuleForm> {
    let [action] = rule.actions.as_deref()? else {
        return None;
    };
    let m = &rule.matchers;
    let phase = static_of(&PHASES, &rule.phase)?;
    let kind = static_of(types_of(phase), &action.typ)?;
    let representable = (phase != "ws_message"
        || (m.headers.is_empty() && m.body_regex.is_empty()))
        && (phase == "response" || (m.resp_headers.is_empty() && m.resp_body_regex.is_empty()))
        && (phase != "response" || m.methods.is_empty())
        && (phase == "response" || m.status.is_empty())
        && (phase == "ws_message" || m.direction.is_empty())
        // A canned response listed redacted (`<sensitive>`, `<N bytes>`) cannot be rebuilt
        // from the form: the JSON editor keeps the placeholder.
        && (kind != "respond" || serde_json::from_str::<Value>(&action.value).is_ok());
    if !representable {
        return None;
    }
    Some(RuleForm {
        name: rule.name.clone(),
        phase,
        kind,
        header: if is_header(kind) {
            action.name.clone()
        } else {
            String::new()
        },
        pattern: if is_replace(kind) {
            action.regex.clone()
        } else {
            String::new()
        },
        value: action.value.clone(),
        regex: is_replace(kind) && !action.literal,
        scope: static_of(&SCOPES, &m.scope)?,
        host: m.host.clone(),
        methods: m.methods.clone(),
        status: m.status.clone(),
        url_regex: m.url_regex.clone(),
        direction: static_of(&DIRECTIONS, &m.direction)?,
        enabled: rule.enabled,
        note: rule.note.clone(),
        sensitive: action.sensitive,
        req_headers: header_lines(&m.headers),
        body_regex: m.body_regex.clone(),
        resp_headers: header_lines(&m.resp_headers),
        resp_body_regex: m.resp_body_regex.clone(),
    })
}

/// The pattern as shown: `"text"` when literal, `/regex/` otherwise.
fn shown_pattern(a: &Action) -> String {
    if a.literal {
        format!("\"{}\"", a.regex)
    } else {
        format!("/{}/", a.regex)
    }
}

fn shown_value(a: &Action) -> String {
    if a.literal {
        format!("\"{}\"", a.value)
    } else {
        a.value.clone()
    }
}

/// One action on one line, e.g. `Header User-Agent: /bot/ → x`.
pub fn action_summary(a: &Action) -> String {
    let value = if a.sensitive {
        "<sensitive>".to_owned()
    } else {
        shown_value(a)
    };
    match a.typ.as_str() {
        "replace_header" => format!("Header {}: {} → {value}", a.name, shown_pattern(a)),
        "add_header" => format!("Add header {}: {value}", a.name),
        "set_header" => format!("Set header {}: {value}", a.name),
        "delete_header" => format!("Remove header {}", a.name),
        "replace_body" => format!("Body {} → {value}", shown_pattern(a)),
        "replace_url" => format!("URL {} → {value}", shown_pattern(a)),
        "replace_first_line" => format!("First line {} → {value}", shown_pattern(a)),
        "replace_status_line" => format!("Status line {} → {value}", shown_pattern(a)),
        "set_body" => "Set body".to_owned(),
        "set_status" => format!("Set status {value}"),
        "set_method" => format!("Set method {value}"),
        "set_path_query" => format!("Set path {value}"),
        "set_target" => format!("Send to {value}"),
        "respond" => "Respond locally".to_owned(),
        other => other.to_owned(),
    }
}

/// The conditions on one line, e.g. `in scope · host *.a.com · POST · 5xx`; `Always` when
/// there are none.
pub fn matcher_summary(m: &Matchers) -> String {
    let mut parts = Vec::new();
    match m.scope.as_str() {
        "in" => parts.push("in scope".to_owned()),
        "out" => parts.push("out of scope".to_owned()),
        _ => (),
    }
    if !m.host.is_empty() {
        parts.push(format!("host {}", m.host));
    }
    if !m.methods.is_empty() {
        parts.push(m.methods.join(","));
    }
    if !m.status.is_empty() {
        parts.push(m.status.join(","));
    }
    if !m.url_regex.is_empty() {
        parts.push(format!("URL /{}/", m.url_regex));
    }
    match m.direction.as_str() {
        "c2s" => parts.push("to server".to_owned()),
        "s2c" => parts.push("to client".to_owned()),
        _ => (),
    }
    if !m.headers.is_empty() {
        parts.push("request headers".to_owned());
    }
    if !m.body_regex.is_empty() {
        parts.push(format!("body /{}/", m.body_regex));
    }
    if !m.resp_headers.is_empty() {
        parts.push("response headers".to_owned());
    }
    if !m.resp_body_regex.is_empty() {
        parts.push(format!("response body /{}/", m.resp_body_regex));
    }
    if parts.is_empty() {
        "Always".to_owned()
    } else {
        parts.join(" · ")
    }
}

/// The new priorities after moving the rule at `from` to `to` in `priorities` (rule
/// priorities in execution order): `(index in the old order, priority)` of each rule whose
/// priority changes, numbering `10, 20, 30…`. Empty when `from` or `to` is out of range.
pub fn reorder(priorities: &[i64], from: usize, to: usize) -> Vec<(usize, i64)> {
    let mut order: Vec<usize> = (0..priorities.len()).collect();
    if from >= order.len() || to >= order.len() {
        return Vec::new();
    }
    let moved = order.remove(from);
    order.insert(to, moved);
    order
        .into_iter()
        .enumerate()
        .filter_map(|(pos, old)| {
            let priority = (pos as i64 + 1) * 10;
            (priorities[old] != priority).then_some((old, priority))
        })
        .collect()
}

/// Comma or whitespace separated values.
pub fn list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(kind: &str, name: &str, regex: &str, value: &str, literal: bool) -> Action {
        Action {
            typ: kind.into(),
            name: name.into(),
            regex: regex.into(),
            value: value.into(),
            literal,
            sensitive: false,
        }
    }

    #[test]
    fn summaries() {
        assert_eq!(
            action_summary(&action("replace_header", "User-Agent", "bot", "x", false)),
            "Header User-Agent: /bot/ → x"
        );
        assert_eq!(
            action_summary(&action("add_header", "X-A", "", "1", false)),
            "Add header X-A: 1"
        );
        assert_eq!(
            action_summary(&action("delete_header", "Cookie", "", "", false)),
            "Remove header Cookie"
        );
        assert_eq!(
            action_summary(&action("replace_body", "", "a", "b", true)),
            "Body \"a\" → \"b\""
        );
        let m = Matchers {
            scope: "in".into(),
            host: "*.a.com".into(),
            methods: vec!["POST".into()],
            status: vec!["5xx".into()],
            ..Matchers::default()
        };
        assert_eq!(matcher_summary(&m), "in scope · host *.a.com · POST · 5xx");
        assert_eq!(matcher_summary(&Matchers::default()), "Always");
    }

    fn rule_of(value: Value) -> RewriteRule {
        serde_json::from_value(value).expect("a rule")
    }

    #[test]
    fn forms_round_trip_through_rule_json() {
        let forms = [
            RuleForm {
                name: "lit".into(),
                phase: "response",
                kind: "replace_body",
                pattern: "a.b".into(),
                value: "X".into(),
                scope: "in",
                status: vec!["404".into(), "5xx".into()],
                direction: "",
                enabled: true,
                ..RuleForm::default()
            },
            RuleForm {
                name: "hdr".into(),
                phase: "request",
                kind: "set_header",
                header: "X-A".into(),
                value: "1".into(),
                scope: "",
                methods: vec!["POST".into()],
                host: "*.a.test".into(),
                direction: "",
                note: "n".into(),
                ..RuleForm::default()
            },
            RuleForm {
                name: "ws".into(),
                phase: "ws_message",
                kind: "replace_body",
                pattern: "(\\d+)".into(),
                value: "<$1>".into(),
                regex: true,
                scope: "out",
                direction: "c2s",
                enabled: true,
                ..RuleForm::default()
            },
        ];
        for form in forms {
            let mut json = rule_json(&form, 20);
            json["id"] = json!(3);
            let rule = rule_of(json);
            assert_eq!(rule.priority, 20);
            assert_eq!(form_of(&rule), Some(form));
        }
        let unnamed = RuleForm {
            phase: "request",
            kind: "replace_first_line",
            scope: "",
            direction: "",
            ..RuleForm::default()
        };
        assert_eq!(
            rule_json(&unnamed, 10)["name"],
            "Request replace in first line"
        );
        assert_eq!(rule_json(&unnamed, 10)["actions"][0]["literal"], true);
    }

    #[test]
    fn complex_rules_go_to_json() {
        let two = rule_of(json!({"phase": "request", "actions": [
            {"type": "set_header", "name": "A", "value": "1"},
            {"type": "set_header", "name": "B", "value": "2"}
        ]}));
        assert_eq!(form_of(&two), None);
        let body = rule_of(json!({"phase": "request", "matchers": {"body_regex": "x"},
            "actions": [{"type": "set_header", "name": "A", "value": "1"}]}));
        let json = serde_json::to_value(&body.matchers).expect("matchers");
        assert!(
            json.get("headers").is_none() && json.get("resp_headers").is_none(),
            "empty header matchers are left out, not null: {json}"
        );
        let ws_body = rule_of(
            json!({"phase": "ws_message", "matchers": {"body_regex": "x"},
            "actions": [{"type": "replace_body", "regex": "a", "value": "b"}]}),
        );
        assert_eq!(form_of(&ws_body), None);
    }

    #[test]
    fn sensitive_values_matchers_and_new_types_stay_in_the_form() {
        let secret = rule_of(json!({"id": 1, "phase": "request",
            "actions": [{"type": "set_header", "name": "A", "value": "<sensitive>", "sensitive": true}]}));
        let form = form_of(&secret).expect("a sensitive rule is a form");
        assert!(form.sensitive);
        assert_eq!(form.value, "<sensitive>", "the placeholder is kept as is");
        assert_eq!(rule_json(&form, 10)["actions"][0]["sensitive"], true);
        let matched = RuleForm {
            name: "st".into(),
            phase: "response",
            kind: "set_status",
            value: "200".into(),
            req_headers: "Authorization\nX-Role: admin".into(),
            resp_headers: "Content-Type: json".into(),
            resp_body_regex: "error".into(),
            ..RuleForm::default()
        };
        let json = rule_json(&matched, 10);
        assert_eq!(
            json["matchers"]["headers"],
            json!([{"name": "Authorization"}, {"name": "X-Role", "value_regex": "admin"}])
        );
        let mut with_id = json;
        with_id["id"] = json!(2);
        assert_eq!(form_of(&rule_of(with_id)), Some(matched));
        let respond = respond_value("404", "Content-Type: text/plain", "aGk=");
        assert_eq!(
            serde_json::from_str::<Value>(&respond).unwrap(),
            json!({"status": 404, "headers": [["Content-Type", "text/plain"]], "body_b64": "aGk="})
        );
        for (name, text) in PRESETS {
            let rule: Value = serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                rule["actions"].as_array().is_some_and(|a| !a.is_empty()),
                "{name}"
            );
        }
    }

    #[test]
    fn reorder_numbers_by_tens() {
        assert_eq!(reorder(&[10, 20, 30], 2, 1), vec![(2, 20), (1, 30)]);
        assert_eq!(reorder(&[0, 0, 0], 0, 1), vec![(1, 10), (0, 20), (2, 30)]);
        assert!(reorder(&[10, 20], 0, 5).is_empty());
    }
}
