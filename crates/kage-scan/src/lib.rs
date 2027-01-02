//! Passive scanner: sandboxed [Rhai](https://rhai.rs) scripts run over one recorded exchange,
//! without sending anything. Each [`Issue`] is an unverified lead: the caller deduplicates by
//! `(rule_id, host, dedup_key)`.
//!
//! A script defines `fn scan(ex)`; only function definitions are kept from a source. `ex` is a
//! map with `url`, `url_template`, `method`, `status` (integer), `scheme` and `host` (lowercase,
//! `""` when the URL does not parse), `content_type`, `req_head`, `req_body`, `resp_head` and
//! `resp_body`. Heads are the start line and one `Name: value` header per line; bodies are
//! content-decoded and read as lossy UTF-8.
//!
//! `scan` returns `()` or an array of issue maps
//! `#{ rule, severity, title, evidence, dedup_key, confidence, marker, marker_part }`: `rule` is
//! dotted lowercase (`secret.aws_key`, at most 64 chars), `severity` one of `info`, `low`,
//! `medium`, `high`, `title` a non-empty string; `evidence` and `dedup_key` are optional strings.
//! `confidence` (`certain`, `firm` or `tentative`) overrides the rule's default. `marker` is the
//! exact text to highlight in the exchange (it may be the raw secret), found in `marker_part`
//! (`request` or `response`, the default). Text fields are clipped to 200 chars. A malformed
//! issue is dropped and reported as a [`ScriptError`], as is a script that throws or exceeds its
//! limits; the other scripts still run.
//!
//! A script may also define `fn rules()`, returning the issue types it emits (Burp "issue
//! definitions"): an array of `#{ id, name, severity, confidence, background, remediation, cwe,
//! references }`. `id`, `name` and `severity` are required; `cwe` is up to 8 integers in
//! 1..=9999 and `references` up to 8 `http(s)://` URLs. Each [`Issue`] carries its rule's
//! [`RuleInfo`] and a [`Confidence`]: the script's value, else the rule's, else firm. A bad
//! definition is skipped with a load warning; the script still scans. When two scripts define the
//! same rule id, the later one in id order wins.
//!
//! Besides Rhai's standard functions and the `kage-hook` helpers (`regex_*`, `json_*`,
//! `base64*`, `hex_*`, `url_*`, `query_*`, `sha256*`, `hmac_sha256*`, `md5*`, `sha1*`, `sha512*`,
//! `hmac_sha1*`, `hmac_sha512*`, `aes_*`, `random_bytes`, `base32_*`, `unix_time`, `totp`, `jwt_*`),
//! scripts can call
//! `shannon_entropy(s)`, `mask_secret(s)` (the first 6 chars and `…`), `header(head, name)`
//! (the first value, or `()`), `header_values(head, name)` and `host_of(url)`.
//!
//! Every run is bounded: 100 000 operations, 32 call levels, 8 MiB per string, 10 000 array
//! items, 1 000 map entries and 256 variables.
//!
//! Built-in scripts (`scripts/*.rhai`) cover security headers and CSP, site isolation, CORS and
//! cross-domain policy files, cookies, transport and authentication, caching, content type and
//! charset, HTML (mixed content, third-party scripts and SRI, forms and CSRF, tabnabbing),
//! parameter reflection and redirects, SQL in request parameters, information disclosure
//! (errors, stack traces, source code, file paths, IPs, emails, cards, SSNs, hashes, comments,
//! banners, exposed files and panels, cloud endpoints, takeover fingerprints), technology
//! fingerprints (servers, frameworks, CMS, WAF/CDN, JavaScript libraries, admin apps),
//! JavaScript libraries and server versions with known vulnerabilities, DOM sinks, serialized
//! objects, GraphQL, and leaked secrets (vendor tokens, connection strings, keyword proximity,
//! JWKS, private JWKs, unsigned JWTs).
//! [`Scanner::with_dir`] adds operator scripts and lets them replace built-ins.

#![forbid(unsafe_code)]

pub mod crawl;
pub mod policy;
pub mod report;
pub mod url_bypass;
pub mod wire;
pub mod xss_cheatsheet;

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use rhai::{AST, Array, CallFnOptions, Dynamic, Engine, ImmutableString, Map, Scope};
use serde::{Deserialize, Serialize};

/// For callers that were asked for cheat sheet entries in a build without them (see `build.rs`):
/// the selectors then select nothing, so that the active checks go on with their own payloads.
pub const NO_CHEATSHEETS: &str = "this build has no PortSwigger cheat sheets: crates.io packages leave them out; \
     install a release build (https://kage.bitbytelab.io/guide/install/)";

/// Longest evidence, title or dedup key.
const MAX_EVIDENCE: usize = 200;
/// Characters of a secret shown in evidence.
const SECRET_SHOWN: usize = 6;
/// Largest script source, in bytes.
const MAX_SOURCE_BYTES: usize = 256 * 1024;
/// Largest request or response body decoded into `ex` (2 MiB so worst-case 3× lossy-UTF-8
/// expansion stays below `ENGINE`'s 8 MiB string limit).
const MAX_BODY_BYTES: usize = 2 << 20;
/// Longest rule id and script id.
const MAX_ID: usize = 64;

/// Built-in scripts, by id: every `scripts/*.rhai`, embedded by build.rs.
const BUILTIN: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/builtin.rs"));

/// One recorded exchange; bodies are already content-decoded.
#[derive(Debug, Clone, Copy)]
pub struct ScanInput<'a> {
    pub url: &'a str,
    /// The exchange's URL template (`/users/{id}`).
    pub url_template: &'a str,
    pub method: &'a str,
    pub status: i32,
    /// Request line and header lines (`Name: value`), one per line.
    pub req_head: &'a str,
    pub req_body: &'a [u8],
    /// Status line and header lines, one per line.
    pub resp_head: &'a str,
    pub resp_body: &'a [u8],
    pub content_type: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

/// How sure a rule is that a hit is real (Burp's certain / firm / tentative).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Tentative,
    #[default]
    Firm,
    Certain,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Tentative => "tentative",
            Confidence::Firm => "firm",
            Confidence::Certain => "certain",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tentative" => Some(Confidence::Tentative),
            "firm" => Some(Confidence::Firm),
            "certain" => Some(Confidence::Certain),
            _ => None,
        }
    }
}

/// The half of an exchange an issue's marker is found in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessagePart {
    Request,
    #[default]
    Response,
}

impl MessagePart {
    pub fn as_str(self) -> &'static str {
        match self {
            MessagePart::Request => "request",
            MessagePart::Response => "response",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "request" => Some(MessagePart::Request),
            "response" => Some(MessagePart::Response),
            _ => None,
        }
    }
}

/// Issue type of a rule (Burp "issue definition"), from the script's optional `fn rules()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    /// The typical severity; a hit may report another.
    pub severity: Severity,
    /// The default confidence of a hit that does not set its own.
    pub confidence: Confidence,
    pub background: String,
    pub remediation: String,
    #[serde(default)]
    pub cwe: Vec<u32>,
    #[serde(default)]
    pub references: Vec<String>,
}

/// A rule hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    /// What matched, at most 200 chars; secrets show only their first 6 chars.
    pub evidence: String,
    /// Identifies the same finding across exchanges of one host (with `rule_id`).
    pub dedup_key: String,
    #[serde(default)]
    pub confidence: Confidence,
    /// The exact text to highlight in `marker_part`; unlike `evidence`, it may be a raw secret.
    #[serde(default)]
    pub marker: String,
    #[serde(default)]
    pub marker_part: MessagePart,
    /// The rule's definition, when its script declares one.
    #[serde(default)]
    pub rule: Option<RuleInfo>,
}

/// A script that failed on one exchange (runtime error, operation limit, malformed issue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptError {
    pub script: String,
    pub message: String,
}

/// What every script found in one exchange, and which scripts failed on it.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub issues: Vec<Issue>,
    pub errors: Vec<ScriptError>,
}

/// Compiled scan scripts, run in id order. Cheap to share; scans on any thread.
pub struct Scanner {
    scripts: Vec<(String, Arc<AST>)>,
    rules: BTreeMap<String, RuleInfo>,
}

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let mut engine = Engine::new();
    engine
        .set_max_operations(100_000)
        .set_max_call_levels(32)
        .set_max_expr_depths(64, 32)
        // Two lossy-UTF-8 1 MiB bodies plus the heads.
        .set_max_string_size(8 << 20)
        .set_max_array_size(10_000)
        .set_max_map_size(1_000)
        .set_max_variables(256)
        .set_max_functions(64)
        .set_strict_variables(true)
        .disable_symbol("eval")
        .on_print(|_| {})
        .on_debug(|_, _, _| {});
    kage_hook::register_stdlib(&mut engine);
    engine
        .register_fn("shannon_entropy", shannon_entropy)
        .register_fn("mask_secret", masked)
        .register_fn("header", |head: &str, name: &str| {
            header(head, name).map_or(Dynamic::UNIT, |v| Dynamic::from(v.to_owned()))
        })
        .register_fn("header_values", |head: &str, name: &str| {
            header_values(head, name)
                .into_iter()
                .map(|v| Dynamic::from(v.to_owned()))
                .collect::<Array>()
        })
        .register_fn("host_of", |url: &str| {
            scheme_host(url).map(|(_, host)| host).unwrap_or_default()
        })
        .register_fn("origin_of", |url: &str| {
            normalized_origin(url).unwrap_or_default()
        })
        .register_fn("parse_http_date", |s: &str| {
            parse_http_date(s).map_or(Dynamic::UNIT, Dynamic::from_int)
        })
        .register_fn("pp_gadgets", || PP_GADGETS.clone());
    engine
});

/// `pp_gadgets()` for `dom.rhai`: per [`xss_cheatsheet::GADGETS`] library
/// `#{name, detect, count, payload}` (payload: its first vector on one line).
static PP_GADGETS: LazyLock<Array> = LazyLock::new(|| {
    xss_cheatsheet::GADGETS
        .iter()
        .map(|g| {
            let mut m = Map::new();
            m.insert("name".into(), g.name.into());
            m.insert("detect".into(), g.detect.into());
            m.insert(
                "count".into(),
                i64::try_from(g.vectors().count())
                    .unwrap_or(i64::MAX)
                    .into(),
            );
            let payload = g
                .vectors()
                .next()
                .map_or_else(String::new, |v| v.code.replace('\n', " "));
            m.insert("payload".into(), payload.into());
            Dynamic::from_map(m)
        })
        .collect()
});

impl Scanner {
    /// The built-in scripts.
    ///
    /// # Panics
    ///
    /// When a built-in script does not compile or declares a bad rule (a build defect the unit
    /// tests catch).
    #[must_use]
    pub fn builtin() -> Scanner {
        let mut warnings = Vec::new();
        let scanner = Scanner::assemble(builtin_scripts(), &mut warnings);
        assert!(warnings.is_empty(), "built-in scan rules: {warnings:?}");
        scanner
    }

    /// The built-in scripts plus `dir/*.rhai` (not recursive), named by file stem; a script
    /// named like a built-in replaces it. Files that fail to load are skipped and reported as
    /// `"{path}: {reason}"` warnings, bad rule definitions as `"{script}: rules(): {reason}"`;
    /// a missing `dir` is no warning.
    #[must_use]
    pub fn with_dir(dir: &Path) -> (Scanner, Vec<String>) {
        let mut scripts = builtin_scripts();
        let mut warnings = Vec::new();
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return (Scanner::assemble(scripts, &mut warnings), warnings);
            }
            Err(e) => {
                warnings.push(format!("{}: {e}", dir.display()));
                return (Scanner::assemble(scripts, &mut warnings), warnings);
            }
        };
        let mut paths: Vec<_> = entries
            .filter_map(Result::ok)
            .filter(|e| {
                // `DirEntry::file_type` does not follow symlinks: skip symlinked scripts so
                // an untrusted symlink in `scripts_dir` can never read files outside it.
                e.file_type().is_ok_and(|ft| ft.is_file())
                    && e.path().extension().is_some_and(|x| x == "rhai")
            })
            .map(|e| e.path())
            .collect();
        paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        for path in paths {
            match load_script(&path) {
                Ok((id, ast)) => {
                    scripts.insert(id, Arc::new(ast));
                }
                Err(reason) => warnings.push(format!("{}: {reason}", path.display())),
            }
        }
        let scanner = Scanner::assemble(scripts, &mut warnings);
        (scanner, warnings)
    }

    /// Collects the rule definitions of `scripts` (in id order; a later definition of the same
    /// rule wins) and builds the scanner. Bad definitions are skipped with a warning.
    fn assemble(scripts: BTreeMap<String, Arc<AST>>, warnings: &mut Vec<String>) -> Scanner {
        let mut rules = BTreeMap::new();
        let mut owners: BTreeMap<String, String> = BTreeMap::new();
        for (script, ast) in &scripts {
            if !ast
                .iter_functions()
                .any(|f| f.name == "rules" && f.params.is_empty())
            {
                continue;
            }
            let out = ENGINE.call_fn_with_options::<Dynamic>(
                CallFnOptions::new().eval_ast(false).rewind_scope(true),
                &mut Scope::new(),
                ast,
                "rules",
                (),
            );
            let value = match out {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!("{script}: rules(): {e}"));
                    continue;
                }
            };
            let type_name = value.type_name();
            let Some(items) = value.try_cast::<Array>() else {
                warnings.push(format!(
                    "{script}: rules(): returned {type_name}, not an array"
                ));
                continue;
            };
            for (index, item) in items.into_iter().enumerate() {
                let rule = match rule_info_from(item) {
                    Ok(rule) => rule,
                    Err(reason) => {
                        warnings.push(format!("{script}: rules(): rule {index}: {reason}"));
                        continue;
                    }
                };
                if let Some(prev) = owners.insert(rule.id.clone(), script.clone())
                    && prev != *script
                {
                    warnings.push(format!(
                        "rule {}: defined by {prev} and {script}; {script} wins",
                        rule.id
                    ));
                }
                rules.insert(rule.id.clone(), rule);
            }
        }
        Scanner {
            scripts: scripts.into_iter().collect(),
            rules,
        }
    }

    /// Script ids, in run order.
    #[must_use]
    pub fn ids(&self) -> Vec<&str> {
        self.scripts.iter().map(|(id, _)| id.as_str()).collect()
    }

    /// The rule definitions the scripts declare, by id.
    pub fn rules(&self) -> impl Iterator<Item = &RuleInfo> {
        self.rules.values()
    }

    /// Runs every script over `i`; issues come in script order.
    #[must_use]
    pub fn scan(&self, i: &ScanInput<'_>) -> ScanOutcome {
        let ex = exchange_map(i);
        let mut outcome = ScanOutcome::default();
        for (id, ast) in &self.scripts {
            let out = ENGINE.call_fn_with_options::<Dynamic>(
                CallFnOptions::new().eval_ast(false).rewind_scope(true),
                &mut Scope::new(),
                ast,
                "scan",
                (ex.clone(),),
            );
            let fail = |message: String| ScriptError {
                script: id.clone(),
                message,
            };
            let value = match out {
                Ok(v) => v,
                Err(e) => {
                    outcome.errors.push(fail(e.to_string()));
                    continue;
                }
            };
            if value.is_unit() {
                continue;
            }
            let type_name = value.type_name();
            let Some(items) = value.try_cast::<Array>() else {
                outcome
                    .errors
                    .push(fail(format!("scan returned {type_name}, not an array")));
                continue;
            };
            for (index, item) in items.into_iter().enumerate() {
                match issue_from(item) {
                    Ok((mut issue, confidence)) => {
                        issue.rule = self.rules.get(&issue.rule_id).cloned();
                        issue.confidence = confidence
                            .or_else(|| issue.rule.as_ref().map(|r| r.confidence))
                            .unwrap_or_default();
                        outcome.issues.push(issue);
                    }
                    Err(reason) => outcome
                        .errors
                        .push(fail(format!("issue {index}: {reason}"))),
                }
            }
        }
        outcome
    }
}

/// The compiled built-in scripts, by id.
///
/// # Panics
///
/// When a built-in script does not compile.
fn builtin_scripts() -> BTreeMap<String, Arc<AST>> {
    BUILTIN
        .iter()
        .map(|(id, src)| {
            let ast = compile(src).unwrap_or_else(|e| panic!("built-in scan script {id}: {e}"));
            ((*id).to_owned(), Arc::new(ast))
        })
        .collect()
}

/// Longest rule name.
const MAX_RULE_NAME: usize = 200;
/// Longest rule background or remediation.
const MAX_RULE_TEXT: usize = 2000;
/// Longest reference URL.
const MAX_REFERENCE: usize = 300;
/// Most CWE ids or references per rule.
const MAX_RULE_LIST: usize = 8;

/// Validates one rule definition map from `fn rules()`.
fn rule_info_from(item: Dynamic) -> Result<RuleInfo, String> {
    let type_name = item.type_name();
    let mut map = item
        .try_cast::<Map>()
        .ok_or_else(|| format!("{type_name} is not a map"))?;
    let mut text = |key: &str, required: bool| -> Result<String, String> {
        match map.remove(key) {
            None => Ok(String::new()),
            Some(v) if v.is_unit() && !required => Ok(String::new()),
            Some(v) => v
                .into_immutable_string()
                .map(|s| s.to_string())
                .map_err(|t| format!("{key} is {t}, not a string")),
        }
    };
    let id = text("id", true)?;
    if !valid_rule_id(&id) {
        return Err(format!(
            "invalid id {id:?} (dotted [a-z0-9_] parts, at most {MAX_ID} chars)"
        ));
    }
    let name = text("name", true)?;
    if name.is_empty() {
        return Err("name is empty".to_owned());
    }
    let severity = text("severity", true)?;
    let severity = Severity::parse(&severity)
        .ok_or_else(|| format!("invalid severity {severity:?} (use info, low, medium or high)"))?;
    let confidence = text("confidence", false)?;
    let confidence = if confidence.is_empty() {
        Confidence::default()
    } else {
        Confidence::parse(&confidence).ok_or_else(|| {
            format!("invalid confidence {confidence:?} (use certain, firm or tentative)")
        })?
    };
    let background = text("background", false)?;
    let remediation = text("remediation", false)?;
    let list = |map: &mut Map, key: &str| -> Result<Array, String> {
        match map.remove(key) {
            None => Ok(Array::new()),
            Some(v) if v.is_unit() => Ok(Array::new()),
            Some(v) => {
                let t = v.type_name();
                let items = v
                    .try_cast::<Array>()
                    .ok_or_else(|| format!("{key} is {t}, not an array"))?;
                if items.len() > MAX_RULE_LIST {
                    return Err(format!(
                        "{key} has {} items (at most {MAX_RULE_LIST})",
                        items.len()
                    ));
                }
                Ok(items)
            }
        }
    };
    let cwe = list(&mut map, "cwe")?
        .into_iter()
        .map(|v| {
            v.as_int()
                .ok()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=9999).contains(n))
                .ok_or_else(|| "cwe items must be integers in 1..=9999".to_owned())
        })
        .collect::<Result<Vec<u32>, String>>()?;
    let references = list(&mut map, "references")?
        .into_iter()
        .map(|v| {
            v.into_immutable_string()
                .ok()
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
                .map(|s| clip(&s, MAX_REFERENCE))
                .ok_or_else(|| "references must be http(s):// URL strings".to_owned())
        })
        .collect::<Result<Vec<String>, String>>()?;
    Ok(RuleInfo {
        id,
        name: clip(&name, MAX_RULE_NAME),
        severity,
        confidence,
        background: clip(&background, MAX_RULE_TEXT),
        remediation: clip(&remediation, MAX_RULE_TEXT),
        cwe,
        references,
    })
}

/// Compiles `source`, keeping only its functions; it must define `scan` with one parameter.
fn compile(source: &str) -> Result<AST, String> {
    let ast = ENGINE
        .compile(source)
        .map_err(|e| e.to_string())?
        .clone_functions_only();
    if ast
        .iter_functions()
        .any(|f| f.name == "scan" && f.params.len() == 1)
    {
        Ok(ast)
    } else {
        Err("no fn scan(ex)".to_owned())
    }
}

/// Reads and compiles the script at `path`; its id is the file stem.
fn load_script(path: &Path) -> Result<(String, AST), String> {
    let id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| valid_script_id(s))
        .ok_or_else(|| format!("script names must be 1-{MAX_ID} chars of [a-z0-9_-]"))?
        .to_owned();
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut source = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut source)
        .map_err(|e| e.to_string())?;
    if source.is_empty() {
        return Err(format!(
            "0 bytes; scripts must be 1-{MAX_SOURCE_BYTES} bytes"
        ));
    }
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "exceeds {MAX_SOURCE_BYTES} bytes; scripts must be 1-{MAX_SOURCE_BYTES} bytes"
        ));
    }
    let source = String::from_utf8(source).map_err(|_| "not UTF-8".to_owned())?;
    Ok((id, compile(&source)?))
}

fn valid_script_id(s: &str) -> bool {
    (1..=MAX_ID).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// `^[a-z0-9_]+(\.[a-z0-9_]+)*$`, at most 64 chars.
fn valid_rule_id(s: &str) -> bool {
    s.len() <= MAX_ID
        && s.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// The `ex` map a script gets.
fn exchange_map(i: &ScanInput<'_>) -> Map {
    let (scheme, host) = scheme_host(i.url).unwrap_or_default();
    let text = |s: &str| Dynamic::from(ImmutableString::from(s));
    let mut m = Map::new();
    m.insert("url".into(), text(i.url));
    m.insert("url_template".into(), text(i.url_template));
    m.insert("method".into(), text(i.method));
    m.insert("status".into(), Dynamic::from_int(i64::from(i.status)));
    m.insert("scheme".into(), text(&scheme));
    m.insert("host".into(), text(&host));
    m.insert("content_type".into(), text(i.content_type));
    let req_body = &i.req_body[..i.req_body.len().min(MAX_BODY_BYTES)];
    let resp_body = &i.resp_body[..i.resp_body.len().min(MAX_BODY_BYTES)];
    m.insert("req_head".into(), text(i.req_head));
    m.insert(
        "req_body".into(),
        text(&kage_charset::decode(
            kage_charset::head_content_type(i.req_head),
            req_body,
        )),
    );
    m.insert("resp_head".into(), text(i.resp_head));
    m.insert(
        "resp_body".into(),
        text(&kage_charset::decode(i.content_type, resp_body)),
    );
    m
}

/// Validates one issue map a script returned; the confidence is `None` when the map has none.
fn issue_from(item: Dynamic) -> Result<(Issue, Option<Confidence>), String> {
    let type_name = item.type_name();
    let mut map = item
        .try_cast::<Map>()
        .ok_or_else(|| format!("{type_name} is not a map"))?;
    let mut text = |key: &str, required: bool| -> Result<String, String> {
        match map.remove(key) {
            None => Ok(String::new()),
            Some(v) if v.is_unit() && !required => Ok(String::new()),
            Some(v) => v
                .into_immutable_string()
                .map(|s| s.to_string())
                .map_err(|t| format!("{key} is {t}, not a string")),
        }
    };
    let rule = text("rule", true)?;
    if !valid_rule_id(&rule) {
        return Err(format!(
            "invalid rule {rule:?} (dotted [a-z0-9_] parts, at most {MAX_ID} chars)"
        ));
    }
    let severity = text("severity", true)?;
    let severity = Severity::parse(&severity)
        .ok_or_else(|| format!("invalid severity {severity:?} (use info, low, medium or high)"))?;
    let title = text("title", true)?;
    if title.is_empty() {
        return Err("title is empty".to_owned());
    }
    let evidence = text("evidence", false)?;
    let dedup_key = text("dedup_key", false)?;
    let confidence = text("confidence", false)?;
    let confidence = if confidence.is_empty() {
        None
    } else {
        Some(Confidence::parse(&confidence).ok_or_else(|| {
            format!("invalid confidence {confidence:?} (use certain, firm or tentative)")
        })?)
    };
    let marker = text("marker", false)?;
    let marker_part = text("marker_part", false)?;
    let marker_part = if marker_part.is_empty() {
        MessagePart::default()
    } else {
        MessagePart::parse(&marker_part).ok_or_else(|| {
            format!("invalid marker_part {marker_part:?} (use request or response)")
        })?
    };
    let issue = Issue {
        rule_id: rule,
        severity,
        title: clip(&title, MAX_EVIDENCE),
        evidence: clip(&evidence, MAX_EVIDENCE),
        dedup_key: clip(&dedup_key, MAX_EVIDENCE),
        confidence: Confidence::default(),
        marker: truncate_chars(&marker, MAX_EVIDENCE),
        marker_part,
        rule: None,
    };
    Ok((issue, confidence))
}

fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_owned(),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => s[..at].to_owned(),
        None => s.to_owned(),
    }
}

/// The first chars of a secret, never the whole value.
fn masked(secret: &str) -> String {
    // Never more than half: a short secret shows nothing.
    let n = secret.chars().count();
    let shown: String = secret
        .chars()
        .take(SECRET_SHOWN.min(n.saturating_sub(SECRET_SHOWN)))
        .collect();
    format!("{shown}…")
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&k| {
            let p = k as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Values of header `name` (case-insensitive) in a stored head (first line skipped).
fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    header_values(head, name).into_iter().next()
}

/// Parses `scheme://[userinfo@]host[:port]` per RFC 3986 with WHATWG `\` authority termination.
/// Returns `(scheme, host, port, bracketed_ipv6)` with `scheme` and `host` lowercased (`host`
/// without brackets) and `port = None` when omitted or empty (`host:/`).
fn parse_authority(url: &str) -> Option<(String, String, Option<u16>, bool)> {
    let (scheme, rest) = url.split_once("://")?;
    let first = *scheme.as_bytes().first()?;
    if !first.is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port_str, bracketed) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (h, port, true)
    } else if let Some((h, p)) = hostport.split_once(':') {
        if p.contains(':') {
            return None;
        }
        (h, Some(p), false)
    } else {
        (hostport, None, false)
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if bracketed {
        if host.contains('[') || host.contains(']') || !host.contains(':') {
            return None;
        }
    } else if host.contains('[') || host.contains(']') {
        return None;
    }
    let port = match port_str {
        None | Some("") => None,
        Some(p) => {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok()?)
        }
    };
    Some((
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port,
        bracketed,
    ))
}

/// `scheme://host[:port]` parts of a URL: (scheme, host without port), lowercased.
fn scheme_host(url: &str) -> Option<(String, String)> {
    let (scheme, host, _, _) = parse_authority(url)?;
    Some((scheme, host))
}

/// Normalized `scheme://host:port` origin tuple (with scheme default port filled in) for RFC 6454
/// same-origin comparison.
fn normalized_origin(url: &str) -> Option<String> {
    let (scheme, host, port, bracketed) = parse_authority(url)?;
    let port = match port {
        Some(p) => p,
        None => match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return None,
        },
    };
    let host_disp = if bracketed { format!("[{host}]") } else { host };
    Some(format!("{scheme}://{host_disp}:{port}"))
}

/// Parses an HTTP/cookie date (`IMF-fixdate`, RFC 850 including 2-digit years, PHP hyphenated
/// 4-digit year, or ANSI `asctime()`) into a Unix timestamp (seconds since 1970-01-01 UTC).
fn parse_http_date(s: &str) -> Option<i64> {
    fn is_weekday(w: &str) -> bool {
        matches!(
            w.to_ascii_lowercase().as_str(),
            "mon"
                | "tue"
                | "wed"
                | "thu"
                | "fri"
                | "sat"
                | "sun"
                | "monday"
                | "tuesday"
                | "wednesday"
                | "thursday"
                | "friday"
                | "saturday"
                | "sunday"
        )
    }
    fn parse_month(m: &str) -> Option<u32> {
        match m.to_ascii_lowercase().as_str() {
            "jan" => Some(1),
            "feb" => Some(2),
            "mar" => Some(3),
            "apr" => Some(4),
            "may" => Some(5),
            "jun" => Some(6),
            "jul" => Some(7),
            "aug" => Some(8),
            "sep" => Some(9),
            "oct" => Some(10),
            "nov" => Some(11),
            "dec" => Some(12),
            _ => None,
        }
    }
    fn parse_digits(s: &str, min_len: usize, max_len: usize) -> Option<u32> {
        if !(min_len..=max_len).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    fn parse_year(s: &str) -> Option<i64> {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: i64 = s.parse().ok()?;
        match s.len() {
            // RFC 6265 §5.1.1 two-digit year rule: 70..=99 → 1970..=1999, 0..=69 → 2000..=2069.
            2 => Some(if n >= 70 { 1900 + n } else { 2000 + n }),
            4 if n >= 1601 => Some(n),
            _ => None,
        }
    }
    fn parse_time(s: &str) -> Option<(u32, u32, u32)> {
        let mut parts = s.split(':');
        let h = parse_digits(parts.next()?, 1, 2)?;
        let m = parse_digits(parts.next()?, 1, 2)?;
        let sec = parse_digits(parts.next()?, 1, 2)?;
        if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
            return None;
        }
        Some((h, m, sec))
    }
    fn is_utc_tz(tz: &str) -> bool {
        tz.eq_ignore_ascii_case("gmt")
            || tz.eq_ignore_ascii_case("utc")
            || tz == "+0000"
            || tz == "-0000"
    }
    fn days_in_month(y: i64, m: u32) -> u32 {
        match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }
    fn parse_dmy_dash(s: &str) -> Option<(u32, u32, i64)> {
        let mut parts = s.split('-');
        let d = parse_digits(parts.next()?, 1, 2)?;
        let m = parse_month(parts.next()?)?;
        let y = parse_year(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some((d, m, y))
    }

    let s = s.trim();
    let (day, month, year, time) = if let Some((dow, rest)) = s.split_once(',') {
        if !is_weekday(dow.trim()) {
            return None;
        }
        let toks: Vec<&str> = rest.split_ascii_whitespace().collect();
        match toks.as_slice() {
            [d, m, y, t, tz] if is_utc_tz(tz) => {
                (parse_digits(d, 1, 2)?, parse_month(m)?, parse_year(y)?, *t)
            }
            [dmy, t, tz] if is_utc_tz(tz) => {
                let (d, m, y) = parse_dmy_dash(dmy)?;
                (d, m, y, *t)
            }
            _ => return None,
        }
    } else {
        let toks: Vec<&str> = s.split_ascii_whitespace().collect();
        match toks.as_slice() {
            [dow, m, d, t, y] if is_weekday(dow) => {
                (parse_digits(d, 1, 2)?, parse_month(m)?, parse_year(y)?, *t)
            }
            [dow, m, d, t, tz, y] if is_weekday(dow) && is_utc_tz(tz) => {
                (parse_digits(d, 1, 2)?, parse_month(m)?, parse_year(y)?, *t)
            }
            [d, m, y, t, tz] if is_utc_tz(tz) => {
                (parse_digits(d, 1, 2)?, parse_month(m)?, parse_year(y)?, *t)
            }
            [dmy, t, tz] if is_utc_tz(tz) => {
                let (d, m, y) = parse_dmy_dash(dmy)?;
                (d, m, y, *t)
            }
            _ => return None,
        }
    };

    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let (hour, min, sec) = parse_time(time)?;
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

/// Helpers prepended to every built-in active check.
pub const ACTIVE_PRELUDE: &str = include_str!("../scripts/active/prelude.rhai");

/// Longest custom active-check script a caller may send.
pub const MAX_ACTIVE_SOURCE_BYTES: usize = 64 * 1024;

/// Compiles a custom active check (`fn check(ex)` with the active prelude) without running it.
pub fn validate_active_script(source: &str) -> Result<(), String> {
    if source.len() > MAX_ACTIVE_SOURCE_BYTES {
        return Err(format!(
            "custom check exceeds {MAX_ACTIVE_SOURCE_BYTES} bytes"
        ));
    }
    // Compile the prelude and the caller's source apart and merge, so error positions name the
    // caller's lines. The real engine adds `scan`, `history` and `browser` dynamically, so
    // compile with strict variables off.
    let mut engine = rhai::Engine::new();
    engine
        .set_max_operations(100_000)
        .set_max_call_levels(32)
        .set_max_expr_depths(64, 32)
        .set_max_string_size(8 << 20)
        .set_max_array_size(10_000)
        .set_max_map_size(1_000)
        .set_max_variables(256)
        .set_max_functions(64)
        .set_strict_variables(false)
        .disable_symbol("eval");
    let prelude = engine
        .compile(format!(
            "fn kg_strength() {{ \"medium\" }}\n{ACTIVE_PRELUDE}"
        ))
        .map_err(|e| format!("active prelude does not compile: {e}"))?;
    let body = engine
        .compile(source)
        .map_err(|e| format!("custom check does not compile: {e}"))?;
    let ast = prelude.merge(&body);
    if !ast
        .iter_functions()
        .any(|f| f.name == "check" && f.params.len() == 1)
    {
        return Err("custom check must define fn check(ex)".to_owned());
    }
    Ok(())
}

/// Where an active check runs within a scan job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckScope {
    /// On every target exchange.
    Exchange,
    /// Once per origin (`scheme://host:port`) per job, on its first target exchange.
    Host,
}

/// A built-in active check: a Rhai script defining `fn check(ex)` over `scan.points` /
/// `scan.probe` that returns issue maps with a CWE and a remediation.
pub struct ActiveCheck {
    /// The check's name (`--builtin` id, script file stem).
    pub name: &'static str,
    pub scope: CheckScope,
    /// Every issue rule id it files, blind `{{oast:<rule>}}` labels included.
    pub rules: &'static [&'static str],
    /// The script source (without the prelude).
    pub src: &'static str,
}

// A macro: `include_str!` needs the script path as a literal.
macro_rules! check {
    ($name:literal, $scope:ident, [$($rule:literal),+ $(,)?]) => {
        ActiveCheck {
            name: $name,
            scope: CheckScope::$scope,
            rules: &[$($rule),+],
            src: include_str!(concat!("../scripts/active/", $name, ".rhai")),
        }
    };
}

/// The built-in active checks run by `job start scan` (`--builtin` picks some). Blind cases
/// send `{{oast:<rule>}}` payloads; their out-of-band hits are filed under that rule by the
/// daemon when they arrive (see [`BLIND_RULES`]).
pub const ACTIVE_CHECKS: &[ActiveCheck] = &[
    check!(
        "sqli",
        Exchange,
        ["sqli-error", "sqli-boolean", "sqli-time", "sqli-oob"]
    ),
    check!(
        "xss",
        Exchange,
        ["xss-reflected", "xss-attribute", "xss-script", "xss-url"]
    ),
    check!("ssti", Exchange, ["ssti"]),
    check!(
        "traversal",
        Exchange,
        ["path-traversal", "source-disclosure"]
    ),
    check!("cmdi", Exchange, ["cmdi-time", "cmdi-output", "cmdi-oob"]),
    check!(
        "xxe",
        Exchange,
        ["xxe", "xinclude", "xml-entity-expansion", "xxe-oob"]
    ),
    check!("redirect", Exchange, ["open-redirect"]),
    check!("ssrf", Exchange, ["ssrf-metadata", "ssrf-oob"]),
    check!("crlf", Exchange, ["crlf-injection"]),
    check!("xss-stored", Exchange, ["xss-stored", "input-stored"]),
    check!("xss-blind", Exchange, ["xss-blind"]),
    check!("dangling-markup", Exchange, ["dangling-markup"]),
    check!("csti", Exchange, ["csti"]),
    check!("code-injection", Exchange, ["code-injection"]),
    check!("ssi", Exchange, ["ssi"]),
    check!("xslt", Exchange, ["xslt-injection"]),
    check!("xml-injection", Exchange, ["xml-injection"]),
    check!("xpath", Exchange, ["xpath-injection"]),
    check!("ldap", Exchange, ["ldap-injection"]),
    check!(
        "nosqli",
        Exchange,
        ["nosqli-error", "nosqli-operator", "nosqli-time"]
    ),
    check!("smtp", Exchange, ["smtp-injection"]),
    check!("log4shell", Exchange, ["log4shell"]),
    check!("text4shell", Exchange, ["text4shell"]),
    check!("hpp", Exchange, ["hpp"]),
    check!("suspect-transform", Exchange, ["suspect-transform"]),
    check!("param-tamper", Exchange, ["param-tamper"]),
    check!("padding-oracle", Exchange, ["padding-oracle"]),
    check!(
        "jwt",
        Exchange,
        [
            "jwt-signature-not-verified",
            "jwt-none-alg",
            "jwt-weak-secret"
        ]
    ),
    check!(
        "host-header",
        Exchange,
        ["host-header-injection", "client-ip-spoofable", "ssrf-host"]
    ),
    check!("cache-poisoning", Exchange, ["cache-poisoning"]),
    check!("cache-deception", Exchange, ["cache-deception"]),
    check!(
        "cors",
        Exchange,
        [
            "cors-arbitrary-origin",
            "cors-null-origin",
            "cors-origin-bypass",
            "cors-http-origin"
        ]
    ),
    check!("csrf", Exchange, ["csrf-token-not-verified", "csrf"]),
    check!("get-for-post", Exchange, ["get-for-post"]),
    check!("forbidden-bypass", Exchange, ["forbidden-bypass"]),
    check!("user-agent", Exchange, ["user-agent-dependent"]),
    check!("backup-files", Exchange, ["backup-file"]),
    check!(
        "graphql",
        Exchange,
        [
            "graphql-introspection",
            "graphql-suggestions",
            "graphql-get",
            "graphql-csrf"
        ]
    ),
    check!("spring4shell", Exchange, ["spring4shell"]),
    check!("shellshock", Exchange, ["shellshock"]),
    check!("php-cgi", Exchange, ["php-cgi-source", "php-cgi-rce"]),
    check!("fastjson", Exchange, ["fastjson"]),
    check!("proto-pollution", Exchange, ["proto-pollution"]),
    check!("dom-xss", Exchange, ["dom-xss"]),
    check!("dom-redirect", Exchange, ["dom-open-redirect"]),
    check!(
        "hidden-files",
        Host,
        [
            "exposed-vcs",
            "exposed-config",
            "exposed-key",
            "exposed-debug",
            "exposed-actuator",
            "exposed-api-docs",
            "exposed-panel",
            "exposed-backup",
            "crossdomain-wildcard"
        ]
    ),
    check!("dir-listing", Host, ["directory-listing"]),
    check!("http-methods", Host, ["trace-enabled", "risky-methods"]),
    check!("cloud-metadata", Host, ["cloud-metadata"]),
    check!("oob-headers", Host, ["ssrf-header", "httpoxy"]),
    check!("react2shell", Host, ["react2shell"]),
    check!(
        "postmessage",
        Host,
        ["postmessage-xss", "postmessage-redirect"]
    ),
];

/// How an out-of-band hit of a labelled probe (`{{oast:<rule>}}` or `{{oast:<rule>.<detail>}}`)
/// is filed.
pub struct BlindRule {
    pub rule: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub cwe: &'static str,
    pub remediation: &'static str,
}

/// The rules of blind active-check probes.
pub const BLIND_RULES: &[BlindRule] = &[
    BlindRule {
        rule: "sqli-oob",
        title: "SQL injection (out-of-band)",
        severity: "high",
        cwe: "89",
        remediation: "Use parameterized queries for every value that reaches SQL; never build queries by string concatenation.",
    },
    BlindRule {
        rule: "cmdi-oob",
        title: "OS command injection (out-of-band)",
        severity: "critical",
        cwe: "78",
        remediation: "Do not pass user input to a shell; call programs with an argument vector and validate values against an allow-list.",
    },
    BlindRule {
        rule: "xxe-oob",
        title: "XML external entity injection (out-of-band)",
        severity: "high",
        cwe: "611",
        remediation: "Disable DTDs and external entity resolution in the XML parser.",
    },
    BlindRule {
        rule: "ssrf-oob",
        title: "Server-side request forgery (out-of-band)",
        severity: "high",
        cwe: "918",
        remediation: "Fetch only allow-listed hosts; resolve and block private, loopback and link-local addresses.",
    },
    BlindRule {
        rule: "ssrf-host",
        title: "Routing-based SSRF via the Host header",
        severity: "high",
        cwe: "918",
        remediation: "Route requests only for known Host values; reject or default every other Host.",
    },
    BlindRule {
        rule: "ssrf-header",
        title: "External service interaction via a request header",
        severity: "medium",
        cwe: "918",
        remediation: "Do not fetch or resolve hosts taken from request headers such as Referer or X-Forwarded-For.",
    },
    BlindRule {
        rule: "httpoxy",
        title: "HTTPoxy: Proxy header used as outbound proxy",
        severity: "high",
        cwe: "20",
        remediation: "Strip the Proxy request header before it reaches CGI or application code (HTTP_PROXY).",
    },
    BlindRule {
        rule: "xss-blind",
        title: "Blind cross-site scripting",
        severity: "high",
        cwe: "79",
        remediation: "Encode stored data for its output context in every view, back-office and log viewers included.",
    },
    BlindRule {
        rule: "smtp-injection",
        title: "SMTP header injection",
        severity: "medium",
        cwe: "93",
        remediation: "Reject CR and LF in values used for mail headers; build mails with a library that validates addresses.",
    },
    BlindRule {
        rule: "log4shell",
        title: "Log4Shell JNDI lookup (CVE-2021-44228)",
        severity: "critical",
        cwe: "917",
        remediation: "Upgrade log4j-core to 2.17.1 or later (or remove the JndiLookup class).",
    },
    BlindRule {
        rule: "text4shell",
        title: "Text4Shell interpolation (CVE-2022-42889)",
        severity: "critical",
        cwe: "917",
        remediation: "Upgrade Apache Commons Text to 1.10.0 or later and never interpolate user input.",
    },
    BlindRule {
        rule: "fastjson",
        title: "Fastjson autoType deserialization",
        severity: "critical",
        cwe: "502",
        remediation: "Upgrade fastjson (or move to fastjson2) and enable safeMode so @type is never honoured.",
    },
];

/// The active check that files issue rule `rule` (blind labels included).
#[must_use]
pub fn check_of_rule(rule: &str) -> Option<&'static ActiveCheck> {
    ACTIVE_CHECKS.iter().find(|c| c.rules.contains(&rule))
}

/// The blind rule of an OAST label `rule` or `rule.detail`.
#[must_use]
pub fn blind_rule(label: &str) -> Option<&'static BlindRule> {
    let key = label.split('.').next().unwrap_or(label);
    BLIND_RULES.iter().find(|r| r.rule == key)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::PathBuf;

    use super::*;

    static SCANNER: LazyLock<Scanner> = LazyLock::new(Scanner::builtin);

    fn input<'a>(resp_head: &'a str, resp_body: &'a [u8]) -> ScanInput<'a> {
        ScanInput {
            url: "https://app.test/api/x",
            url_template: "/api/x",
            method: "GET",
            status: 200,
            req_head: "GET /api/x HTTP/1.1\nHost: app.test\n",
            req_body: b"",
            resp_head,
            resp_body,
            content_type: "application/json",
        }
    }

    /// The built-in scripts' issues on `i`; no script may fail.
    fn passive_scan(i: &ScanInput<'_>) -> Vec<Issue> {
        let out = SCANNER.scan(i);
        assert!(
            out.errors.is_empty(),
            "built-in scripts failed: {:?}",
            out.errors
        );
        out.issues
    }

    fn rules(i: &ScanInput<'_>) -> Vec<String> {
        passive_scan(i).into_iter().map(|x| x.rule_id).collect()
    }

    const HEAD: &str = "HTTP 200\nContent-Type: application/json\n";

    #[test]
    fn exchange_map_decodes_bodies_in_their_charset() {
        let i = ScanInput {
            content_type: "text/plain; charset=windows-1252",
            ..input("HTTP 200\n", b"caf\xe9")
        };
        let m = exchange_map(&i);
        let body = m["resp_body"]
            .clone()
            .into_immutable_string()
            .expect("text");
        assert_eq!(body.as_str(), "café");
    }

    #[test]
    fn aws_key() {
        let hits = passive_scan(&input(HEAD, br#"{"k":"AKIAABCDEFGHIJKLMNOP"}"#));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "secret.aws_key");
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].evidence, "AKIAAB…");
        assert_eq!(hits[0].dedup_key, "AKIAABCDEFGHIJKLMNOP");
        assert!(rules(&input(HEAD, br#"{"k":"AKIAabcdefghijklmnop"}"#)).is_empty());
    }

    #[test]
    fn private_key() {
        let body = b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
        assert_eq!(rules(&input(HEAD, body)), ["secret.private_key"]);
        assert!(rules(&input(HEAD, b"-----BEGIN PUBLIC KEY-----")).is_empty());
    }

    #[test]
    fn gcp_key() {
        let body = b"key=AIzaSyA-1234567890abcdefghijklmnopqrstu";
        assert_eq!(rules(&input(HEAD, body)), ["secret.gcp_key"]);
        assert!(rules(&input(HEAD, b"key=AIzaShort")).is_empty());
    }

    #[test]
    fn assignment_needs_entropy() {
        let hit = br#"{"api_key": "x7Gq2LmP9vRt4KwZ8sNb"}"#;
        let hits = passive_scan(&input(HEAD, hit));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "secret.assignment");
        assert_eq!(hits[0].title, "Hard-coded api_key in a response");
        assert_eq!(hits[0].evidence, "api_key=x7Gq2L…");
        assert_eq!(hits[0].dedup_key, "x7Gq2LmP9vRt4KwZ8sNb");
        let low = br#"{"api_key": "aaaaaaaaaaaaaaaaaaaa"}"#;
        assert!(rules(&input(HEAD, low)).is_empty());
    }

    #[test]
    fn jwt() {
        let body = b"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";
        assert_eq!(rules(&input(HEAD, body)), ["secret.jwt"]);
        assert!(rules(&input(HEAD, b"eyJhbGciOiJ")).is_empty());
    }

    #[test]
    fn cors_reflected_and_null() {
        let mut i = input(
            "HTTP 200\nAccess-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true\n",
            b"",
        );
        i.req_head = "GET /api/x HTTP/1.1\nOrigin: https://evil.test\n";
        let hits = passive_scan(&i);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].rule_id.as_str(), hits[0].severity),
            ("cors.reflected_origin", Severity::High)
        );
        // Same-host origin is not a finding.
        i.req_head = "GET /api/x HTTP/1.1\nOrigin: https://app.test\n";
        i.resp_head = "HTTP 200\nAccess-Control-Allow-Origin: https://app.test\n";
        assert!(rules(&i).is_empty());
        i.resp_head =
            "HTTP 200\nAccess-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true\n";
        assert_eq!(rules(&i), ["cors.null_origin"]);
        i.resp_head = "HTTP 200\nAccess-Control-Allow-Origin: null\n";
        assert!(rules(&i).is_empty());
    }

    #[test]
    fn weak_session_cookie() {
        let i = input(
            "HTTP 200\nSet-Cookie: SESSIONID=abc; Path=/; HttpOnly; SameSite=Lax\n",
            b"",
        );
        let hits = passive_scan(&i);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "cookie.weak_flags");
        assert_eq!(hits[0].dedup_key, "SESSIONID");
        assert_eq!(hits[0].title, "Session cookie SESSIONID without Secure");
        assert_eq!(hits[0].evidence, "Set-Cookie: SESSIONID=…; missing Secure");
        let ok = input(
            "HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\n",
            b"",
        );
        assert!(rules(&ok).is_empty());
        let mut http = input("HTTP 200\nSet-Cookie: sid=abc; SameSite=Lax\n", b"");
        http.url = "http://app.test/";
        assert!(rules(&http).is_empty());
    }

    #[test]
    fn html_without_csp() {
        let mut i = input("HTTP 200\nContent-Type: text/html\n", b"<html></html>");
        i.content_type = "text/html; charset=utf-8";
        assert!(has(&i, "headers.no_csp"));
        i.resp_head = "HTTP 200\nContent-Security-Policy: default-src 'self'\n";
        assert!(!has(&i, "headers.no_csp"));
    }

    #[test]
    fn sourcemap() {
        let mut i = input(
            "HTTP 200\n",
            b"console.log(1)\n//# sourceMappingURL=app.js.map",
        );
        i.content_type = "application/javascript";
        assert_eq!(rules(&i), ["disclosure.sourcemap"]);
        i.resp_body = b"console.log(1)";
        assert!(rules(&i).is_empty());
        i.resp_head = "HTTP 200\nX-SourceMap: /app.js.map\n";
        let hits = passive_scan(&i);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence, "SourceMap: /app.js.map");
    }

    #[test]
    fn stack_trace() {
        let body = b"Traceback (most recent call last):\n  File \"x.py\"";
        assert_eq!(rules(&input(HEAD, body)), ["disclosure.stack_trace"]);
        let java = b"\tat com.acme.Svc.run(Svc.java:42)";
        assert_eq!(rules(&input(HEAD, java)), ["disclosure.stack_trace"]);
        assert!(rules(&input(HEAD, b"all good")).is_empty());
    }

    #[test]
    fn graphql_introspection() {
        let mut i = input(HEAD, br#"{"data":{"__schema":{"types":[]}}}"#);
        i.req_body = br#"{"query":"{ __schema { types { name } } }"}"#;
        assert_eq!(rules(&i), ["graphql.introspection"]);
        i.req_body = br#"{"query":"{ me { id } }"}"#;
        assert!(rules(&i).is_empty());
    }

    fn has(i: &ScanInput<'_>, rule: &str) -> bool {
        rules(i).iter().any(|r| r == rule)
    }

    fn html<'a>(head: &'a str, body: &'a [u8]) -> ScanInput<'a> {
        let mut i = input(head, body);
        i.content_type = "text/html; charset=utf-8";
        i
    }

    const H: &str = "HTTP 200\nContent-Type: text/html; charset=utf-8\n";

    #[test]
    fn headers_rules() {
        let i = html(H, b"<html></html>");
        for rule in [
            "headers.clickjacking",
            "headers.hsts",
            "headers.no_xcto",
            "headers.no_permissions_policy",
        ] {
            assert!(has(&i, rule), "{rule}");
        }
        let weak = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: script-src 'self' 'unsafe-inline'\n";
        assert!(has(&html(weak, b"<html></html>"), "headers.csp_weak"));
        let nonce = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: script-src 'self' 'unsafe-inline' 'nonce-abc'\n";
        assert!(!has(&html(nonce, b"<html></html>"), "headers.csp_weak"));
        let meta = b"<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self' 'unsafe-inline'\"></head></html>";
        assert!(has(&html(H, meta), "headers.csp_weak"));
        let split = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: frame-ancestors 'self'\nContent-Security-Policy: default-src 'self'\n";
        assert!(!has(&html(split, b"<html></html>"), "headers.csp_weak"));
        let referrer =
            "HTTP 200\nContent-Type: text/html; charset=utf-8\nReferrer-Policy: unsafe-url\n";
        assert!(has(
            &html(referrer, b"<html></html>"),
            "headers.referrer_policy_unsafe"
        ));
        let mut i = html(H, b"<html></html>");
        i.url = "http://app.test/";
        assert!(has(&i, "tls.unencrypted"));
        i.url = "http://localhost/";
        assert!(!has(&i, "tls.unencrypted"));
        let xfo = "HTTP 200\nContent-Type: text/html; charset=utf-8\nX-Frame-Options: DENY\n";
        assert!(!has(&html(xfo, b"<html></html>"), "headers.clickjacking"));
        let hsts = "HTTP 200\nContent-Type: text/html; charset=utf-8\nStrict-Transport-Security: max-age=31536000\n";
        assert!(!has(&html(hsts, b"<html></html>"), "headers.hsts"));
        assert!(has(&html(H, b"<html></html>"), "headers.site_isolation"));
        let isolated = "HTTP 200\nContent-Type: text/html; charset=utf-8\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Embedder-Policy: require-corp\nCross-Origin-Resource-Policy: same-origin\n";
        assert!(!has(
            &html(isolated, b"<html></html>"),
            "headers.site_isolation"
        ));
        let report_only = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy-Report-Only: default-src 'self'\n";
        let i = html(report_only, b"<html></html>");
        assert!(has(&i, "headers.csp_report_only"));
        assert!(!has(&i, "headers.no_csp"));
        let style = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'\n";
        let i = html(style, b"<html></html>");
        assert!(has(&i, "headers.csp_style_inline"));
        assert!(has(&i, "headers.csp_no_form_action"));
        let form = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: default-src 'self'; form-action 'self'\n";
        let i = html(form, b"<html></html>");
        assert!(!has(&i, "headers.csp_style_inline"));
        assert!(!has(&i, "headers.csp_no_form_action"));
        let cdn = "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: script-src 'self' https://cdnjs.cloudflare.com; form-action 'self'\n";
        assert!(has(&html(cdn, b"<html></html>"), "headers.csp_weak"));
    }

    #[test]
    fn cors_rules() {
        let both =
            "HTTP 200\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\n";
        assert!(has(&input(both, b""), "cors.wildcard_credentials"));
        let mut i = input("HTTP 200\nAccess-Control-Allow-Origin: *\n", b"{}");
        assert!(has(&i, "cors.wildcard"));
        i.content_type = "application/javascript";
        assert!(!has(&i, "cors.wildcard"));
        let plain = "HTTP 200\nAccess-Control-Allow-Origin: http://app.test\nAccess-Control-Allow-Credentials: true\n";
        assert!(has(&input(plain, b""), "cors.unencrypted_origin"));
        let mut i = input(
            "HTTP 200\n",
            b"<cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>",
        );
        i.url = "https://app.test/crossdomain.xml";
        i.content_type = "text/xml";
        assert!(has(&i, "cors.crossdomain_policy"));
        i.resp_body =
            b"<cross-domain-policy><allow-access-from domain=\"*.app.test\"/></cross-domain-policy>";
        assert!(!has(&i, "cors.crossdomain_policy"));
        i.url = "https://app.test/clientaccesspolicy.xml";
        i.resp_body = b"<access-policy><cross-domain-access><policy><allow-from><domain uri=\"*\"/></allow-from></policy></cross-domain-access></access-policy>";
        assert!(has(&i, "cors.crossdomain_policy"));
    }

    #[test]
    fn cookies_rules() {
        let i = input(
            "HTTP 200\nSet-Cookie: sessionid=abc; Secure; HttpOnly\n",
            b"",
        );
        assert!(has(&i, "cookie.no_samesite"));
        let strict = "HTTP 200\nSet-Cookie: sessionid=abc; Secure; HttpOnly; SameSite=Strict\n";
        assert!(!has(&input(strict, b""), "cookie.no_samesite"));
        let mut i = input("HTTP 200\nSet-Cookie: pref=1; Domain=.app.test\n", b"");
        i.url = "https://www.app.test/x";
        assert!(has(&i, "cookie.parent_domain"));
        let dup = "HTTP 200\nSet-Cookie: a=1\nSet-Cookie: a=2\n";
        assert!(has(&input(dup, b""), "cookie.duplicate"));
        let persistent =
            "HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=3600\n";
        assert!(has(&input(persistent, b""), "cookie.persistent_session"));
        let expired = "HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=0\n";
        assert!(!has(&input(expired, b""), "cookie.persistent_session"));
        let reset = "HTTP 200\nSet-Cookie: a=; Max-Age=0\nSet-Cookie: a=2\n";
        assert!(!has(&input(reset, b""), "cookie.duplicate"));
        let shiro = "HTTP 200\nSet-Cookie: rememberMe=deleteMe; Path=/\n";
        assert!(has(&input(shiro, b""), "cookie.shiro_remember_me"));
    }

    #[test]
    fn disclosure_rules() {
        let cases: [(&[u8], &str); 8] = [
            (
                b"You have an error in your SQL syntax; check the manual",
                "disclosure.sql_error",
            ),
            (b"<title>Werkzeug Debugger</title>", "disclosure.debug_page"),
            (
                b"failed to open stream: No such file or directory",
                "disclosure.file_error",
            ),
            (b"backend at 10.0.12.7:8080", "disclosure.private_ip"),
            (b"contact admin@corp-mail.io", "disclosure.email"),
            (b"card 4111111111111111 ok", "disclosure.credit_card"),
            (
                b"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
                "disclosure.hash",
            ),
            (b"goroutine 1 [running]:", "disclosure.stack_trace"),
        ];
        for (body, rule) in cases {
            assert!(has(&input(HEAD, body), rule), "{rule}");
        }
        assert!(!has(
            &input(HEAD, b"version 1.10.0.12.7"),
            "disclosure.private_ip"
        ));
        assert!(!has(&input(HEAD, b"logo@2x.png"), "disclosure.email"));
        assert!(!has(
            &input(HEAD, b"card 4111111111111112 ok"),
            "disclosure.credit_card"
        ));
        assert!(has(
            &html(H, b"<html><!-- TODO remove admin password --></html>"),
            "disclosure.suspicious_comment"
        ));
        assert!(has(
            &html(H, b"<title>Index of /backup</title>"),
            "disclosure.directory_listing"
        ));
        let mut robots = input(HEAD, b"User-agent: *\nDisallow: /admin\n");
        robots.url = "https://app.test/robots.txt";
        robots.content_type = "text/plain";
        assert!(has(&robots, "disclosure.robots_txt"));
        // Thousands of comments must not overflow the regex result limits.
        let mut bundle = "// note\n".repeat(20_000);
        bundle.push_str("/* FIXME: drop legacy path */\n");
        let mut many = input(HEAD, bundle.as_bytes());
        many.content_type = "application/javascript";
        assert!(has(&many, "disclosure.suspicious_comment"));
        let mut js = input(HEAD, b"console.log('login', user, password);");
        js.content_type = "application/javascript";
        assert!(has(&js, "disclosure.password_in_js_log"));
        assert!(has(
            &input(HEAD, b"<?php echo $db_password; ?>"),
            "disclosure.source_code"
        ));
        assert!(has(
            &input(
                HEAD,
                b"Warning: include(): failed in /var/www/html/app/config.php on line 3"
            ),
            "disclosure.full_path"
        ));
        assert!(!has(
            &input(HEAD, b"see https://cdn.test/var/www/x.php"),
            "disclosure.full_path"
        ));
        assert!(has(&input(HEAD, b"SSN: 123-45-6789"), "disclosure.ssn"));
        assert!(!has(&input(HEAD, b"id 000-12-3456"), "disclosure.ssn"));
    }

    #[test]
    fn secrets_rules() {
        assert!(has(
            &input(HEAD, b"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
            "secret.token"
        ));
        assert!(has(
            &input(HEAD, b"mongodb+srv://admin:S3cr3tPass@cluster0.db.net/x"),
            "secret.connection_string"
        ));
        assert!(!has(
            &input(HEAD, b"postgres://user:password@db"),
            "secret.connection_string"
        ));
        assert!(has(
            &input(
                HEAD,
                b"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            ),
            "secret.aws_secret"
        ));
        assert!(has(&input(HEAD, b"ABIAABCDEFGHIJKLMNOP"), "secret.aws_key"));
        assert!(has(
            &input(HEAD, b"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
            "secret.private_key"
        ));
        let jwks = input(
            HEAD,
            br#"{"keys":[{"kty":"RSA","kid":"1","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw","e":"AQAB"}]}"#,
        );
        assert!(has(&jwks, "secret.jwks"));
        assert!(!has(&jwks, "secret.jwk_private"));
        assert!(has(
            &input(
                HEAD,
                br#"{"kty":"RSA","e":"AQAB","d":"X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9"}"#
            ),
            "secret.jwk_private"
        ));
        let mut i = input(HEAD, b"");
        i.req_head = "GET /api/x HTTP/1.1\nHost: app.test\nAuthorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.\n";
        let hit = passive_scan(&i)
            .into_iter()
            .find(|x| x.rule_id == "secret.jwt_alg_none")
            .expect("secret.jwt_alg_none");
        assert_eq!(hit.marker_part, MessagePart::Request);
        i.req_head = "GET /api/x HTTP/1.1\nHost: app.test\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.\n";
        assert!(!has(&i, "secret.jwt_alg_none"));
    }

    #[test]
    fn secrets_keyword_rules() {
        let body = br#"adobe_key = "0123456789abcdef0123456789abcdef""#;
        assert!(has(&input(HEAD, body), "secret.keyword"));
    }

    /// Every chunk `script::func()` returns fits kage-hook's regex limits and has one capture
    /// group per entry of its `names_key` array.
    fn assert_chunks(script: &str, func: &str, names_key: &str) {
        let scripts = builtin_scripts();
        let chunks = ENGINE
            .call_fn::<Array>(&mut Scope::new(), &scripts[script], func, ())
            .unwrap_or_else(|e| panic!("{script}::{func}(): {e}"));
        assert!(!chunks.is_empty(), "{script}::{func}");
        for (index, chunk) in chunks.into_iter().enumerate() {
            let map = chunk.cast::<Map>();
            let re = map
                .get("re")
                .and_then(|v| v.clone().into_string().ok())
                .expect("re");
            let names = map
                .get(names_key)
                .and_then(|v| v.clone().try_cast::<Array>())
                .expect(names_key);
            assert!(
                re.len() <= 1024,
                "{script}::{func} chunk {index}: {} bytes",
                re.len()
            );
            let compiled = regex::RegexBuilder::new(&re)
                .size_limit(1 << 20)
                .build()
                .unwrap_or_else(|e| panic!("{script}::{func} chunk {index}: {e}"));
            assert_eq!(
                compiled.captures_len(),
                names.len() + 1,
                "{script}::{func} chunk {index}"
            );
        }
    }

    #[test]
    fn keyword_chunks_compile() {
        assert_chunks("secrets_keyword", "chunks", "names");
    }

    #[test]
    fn vulnjs_chunks_compile() {
        for func in ["uri_chunks", "filename_chunks", "content_chunks"] {
            assert_chunks("vulnjs", func, "libs");
        }
    }

    #[test]
    fn graphql_rules() {
        let mut i = input(
            HEAD,
            br#"{"errors":[{"message":"Cannot query field \"usr\" on type \"Query\". Did you mean \"user\"?"}]}"#,
        );
        i.url = "https://app.test/graphql";
        i.req_body = br#"{"query":"{ usr }"}"#;
        assert!(has(&i, "graphql.suggestions"));
        let mut i = input(HEAD, br#"{"data":{"me":{"id":"1"}}}"#);
        i.url = "https://app.test/graphql?query=%7B%20me%20%7B%20id%20%7D%20%7D";
        assert!(has(&i, "graphql.get_query"));
    }

    #[test]
    fn html_rules() {
        let cases: [(&[u8], &str); 7] = [
            (
                b"<script src=\"http://cdn.test/a.js\"></script>",
                "html.mixed_content",
            ),
            (
                b"<script src=\"https://cdn.other.test/a.js\"></script>",
                "html.cross_domain_script",
            ),
            (
                b"<link rel=\"stylesheet\" href=\"https://cdn.other.test/a.css\">",
                "html.sri_missing",
            ),
            (
                b"<script src=\"https://cdn.polyfill.io/v3/polyfill.min.js\"></script>",
                "html.malicious_script",
            ),
            (
                b"<a href=\"https://other.test/\" target=\"_blank\" rel=\"opener\">x</a>",
                "html.reverse_tabnabbing",
            ),
            (
                b"<form method=\"post\" action=\"/save\"><input name=\"title\"></form>",
                "html.form_no_csrf",
            ),
            (
                b"<form method=\"post\" action=\"http://app.test/save\"><input name=\"q\"></form>",
                "html.form_https_to_http",
            ),
        ];
        for (body, rule) in cases {
            assert!(has(&html(H, body), rule), "{rule}");
        }
        let sri = b"<script src=\"https://cdn.other.test/a.js\" integrity=\"sha384-x\"></script>";
        assert!(!has(&html(H, sri), "html.cross_domain_script"));
        let csrf = b"<form method=\"post\" action=\"/save\"><input type=\"hidden\" name=\"csrf_token\" value=\"x\"><input name=\"title\"></form>";
        assert!(!has(&html(H, csrf), "html.form_no_csrf"));
        let mut login = html(
            H,
            b"<form method=\"post\" action=\"/login\"><input type=\"password\" name=\"p\"></form>",
        );
        login.url = "http://app.test/login";
        assert!(has(&login, "html.password_cleartext"));
        assert!(has(
            &html(H, b"<input type=\"file\" name=\"doc\">"),
            "html.file_upload"
        ));
        let get = html(
            H,
            b"<form action=\"/login\"><input type=\"password\" name=\"p\"></form>",
        );
        assert!(has(&get, "html.password_get"));
        assert!(has(&get, "html.password_autocomplete"));
        assert!(!has(
            &html(
                H,
                b"<form method=\"post\" action=\"/login\"><input type=\"password\" name=\"p\" autocomplete=\"off\"></form>"
            ),
            "html.password_autocomplete"
        ));
        assert!(has(
            &html(
                H,
                b"<form method=\"post\" action=\"https://other.test/collect\"><input name=\"q\"></form>"
            ),
            "html.cross_domain_post"
        ));
        assert!(has(
            &html(
                H,
                b"<html><head><link rel=\"stylesheet\" href=\"style.css\"></head></html>"
            ),
            "html.relative_stylesheet"
        ));
        assert!(!has(
            &html(
                H,
                b"<!DOCTYPE html><html><head><link rel=\"stylesheet\" href=\"style.css\"></head></html>"
            ),
            "html.relative_stylesheet"
        ));
    }

    #[test]
    fn dom_rules() {
        let mut i = input(HEAD, b"el.innerHTML = location.hash.slice(1);");
        i.content_type = "application/javascript";
        assert!(has(&i, "dom.source_sink"));
        i.resp_body = b"window.addEventListener('message', function(e){ eval(e.data); });";
        assert!(has(&i, "dom.postmessage_no_origin_check"));
        i.resp_body = b"window.addEventListener('message', function(e){ if (e.origin !== 'https://a') return; eval(e.data); });";
        assert!(!has(&i, "dom.postmessage_no_origin_check"));

        let page = html(
            H,
            b"<script src=\"https://cdnjs.cloudflare.com/ajax/libs/dompurify/2.0.12/purify.min.js\"></script>",
        );
        let hits = passive_scan(&page);
        assert!(
            hits.iter()
                .any(|x| x.rule_id == "dom.prototype_pollution_gadget"
                    && x.title == "Prototype pollution gadget: DOMPurify"),
            "{hits:?}"
        );
        assert!(!has(
            &html(H, b"<script src=\"/app.js\"></script>"),
            "dom.prototype_pollution_gadget"
        ));
    }

    #[test]
    fn serialization_rules() {
        let mut i = input(HEAD, b"");
        i.req_head = "GET /api/x HTTP/1.1\nHost: app.test\nCookie: state=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA\n";
        let hits = passive_scan(&i);
        let hit = hits
            .iter()
            .find(|x| x.rule_id == "serialization.object")
            .expect("serialization.object");
        assert_eq!(hit.marker_part, MessagePart::Request);
        assert!(has(
            &input(HEAD, b"data=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA"),
            "serialization.object"
        ));
        let jsf = b"<input type=\"hidden\" name=\"javax.faces.ViewState\" value=\"rO0ABXVyABNbTGphdmEubGFuZy5PYmplY3Q7\">";
        assert!(has(&html(H, jsf), "serialization.jsf_viewstate"));
    }

    #[test]
    fn reflection_rules() {
        let mut i = input("HTTP 302\nLocation: https://evil.test/x\n", b"");
        i.status = 302;
        i.url = "https://app.test/go?next=https://evil.test/x";
        assert!(has(&i, "redirect.user_controlled"));
        let mut i = input(
            "HTTP 302\nLocation: /home\n",
            b"<a href=/a>a</a><a href=/b>b</a>",
        );
        i.status = 302;
        assert!(has(&i, "redirect.big_body"));
        let cases: [(&str, &[u8], &str); 3] = [
            (
                "https://app.test/api/x?q=probe1234",
                b"<input value=\"probe1234\">",
                "reflection.html_attribute",
            ),
            (
                "https://app.test/api/x?cb=probe1234",
                b"<div onclick=\"go('probe1234')\">",
                "reflection.js_event",
            ),
            (
                "https://app.test/api/x?q=probe12345",
                b"<p>Results for probe12345</p>",
                "reflection.input_returned",
            ),
        ];
        for (url, body, rule) in cases {
            let mut i = html(H, body);
            i.url = url;
            assert!(has(&i, rule), "{rule}");
        }
        let mut i = html(H, b"<p>x</p>");
        i.url = "https://app.test/api/x?enc=windows-1252";
        i.content_type = "text/html; charset=windows-1252";
        assert!(has(&i, "reflection.charset"));
        let mut i = input("HTTP 200\nSet-Cookie: lang=probe1234\n", b"");
        i.url = "https://app.test/api/x?lang=probe1234";
        assert!(has(&i, "cookie.user_controlled"));
        let mut i = input("HTTP 200\nSet-Cookie: remember=hunter2pass\n", b"");
        i.method = "POST";
        i.req_head = "POST /api/x HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n";
        i.req_body = b"user=bob&password=hunter2pass";
        assert!(has(&i, "cookie.password_value"));
    }

    #[test]
    fn url_rules() {
        let mut i = input(HEAD, b"");
        i.url = "https://app.test/x;jsessionid=1A530637289A03B0";
        assert!(has(&i, "url.session_id"));
        i.url = "https://app.test/api/x?sid=abc";
        assert!(!has(&i, "url.session_id"));
        i.url = "https://app.test/api/x?user=bob&password=secret1";
        assert!(has(&i, "url.password_in_query"));
        assert!(has(&i, "url.sensitive_param"));
        i.url = "https://app.test/api/x?email=bob@corp.io";
        assert!(has(&i, "url.sensitive_param"));
        let mut i = input(HEAD, b"");
        i.req_head = "GET /api/x HTTP/1.1\nHost: app.test\nReferer: https://other.test/page?token=abcdef123456\n";
        assert!(has(&i, "referer.sensitive_leak"));
        let mut i = input(HEAD, b"");
        i.url = "http://app.test/x";
        i.req_head = "GET /x HTTP/1.1\nHost: app.test\nAuthorization: Basic Ym9iOnB3\n";
        assert!(has(&i, "auth.cleartext"));
        let mut i = input(HEAD, b"");
        i.method = "POST";
        i.req_head = "POST /api/x HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n";
        i.req_body = b"grant_type=password&username=a&password=b";
        assert!(has(&i, "auth.oauth_password_grant"));
        i.req_body = b"filter=delete+from+orders";
        assert!(has(&i, "request.sql_statement"));
        let mut i = input(HEAD, b"");
        i.url = "https://app.test/api/x?q=select%20name%2C%20email%20from%20users%20where%20id%3D1";
        assert!(has(&i, "request.sql_statement"));
        i.url = "https://app.test/api/x?q=please%20select%20one%20from%20the%20list";
        assert!(!has(&i, "request.sql_statement"));
    }

    #[test]
    fn banners_rules() {
        let cases = [
            ("Server: Apache/2.4.41 (Ubuntu)", "banner.server_version"),
            ("X-Powered-By: PHP/7.4.3", "banner.x_powered_by"),
            ("X-AspNet-Version: 4.0.30319", "banner.aspnet_version"),
            ("X-Backend-Server: app-02", "banner.backend_server"),
            ("X-Debug-Token: 1a2b3c", "banner.debug_header"),
            ("Server: Apache/2.2.15 OpenSSL/1.0.1e", "banner.heartbleed"),
            ("Allow: GET, POST, TRACE", "banner.dangerous_methods"),
        ];
        for (header, rule) in cases {
            let head = format!("HTTP 200\n{header}\n");
            assert!(has(&input(&head, b""), rule), "{rule}");
        }
        assert!(!has(
            &input("HTTP 200\nX-Powered-By: Express\n", b""),
            "banner.x_powered_by"
        ));
        let mut i = input(
            "HTTP 404\n",
            b"<address>Apache/2.4.41 (Ubuntu) Server at app.test Port 443</address>",
        );
        i.status = 404;
        assert!(has(&i, "banner.in_page"));
    }

    #[test]
    fn cache_rules() {
        let mut i = input(HEAD, b"{}");
        i.req_head = "GET /api/x HTTP/1.1\nHost: app.test\nCookie: sid=1\n";
        assert!(has(&i, "cache.sensitive_cacheable"));
        i.resp_head = "HTTP 200\nContent-Type: application/json\nCache-Control: no-store\n";
        assert!(!has(&i, "cache.sensitive_cacheable"));
        i.resp_head = "HTTP 200\nContent-Type: application/json\nX-Cache: HIT from cdn\n";
        assert!(has(&i, "cache.hit_authenticated"));
        let i = input(
            "HTTP 200\nSet-Cookie: a=1\nCache-Control: public, max-age=600\n",
            b"",
        );
        assert!(has(&i, "cache.set_cookie_cacheable"));
    }

    #[test]
    fn content_rules() {
        let mut i = input("HTTP 200\n", b"hello");
        i.content_type = "";
        assert!(has(&i, "content.type_missing"));
        assert!(has(
            &input(HEAD, b"<!DOCTYPE html><html></html>"),
            "content.type_mismatch"
        ));
        let mut i = input("HTTP 200\n", br#"{"a":1}"#);
        i.content_type = "text/html";
        assert!(has(&i, "content.type_mismatch"));
        let multi = "HTTP 200\nContent-Type: text/html\nContent-Type: application/json\n";
        assert!(has(&input(multi, b"{}"), "content.multiple_types"));
        let mut i = input("HTTP 200\n", b"<html></html>");
        i.content_type = "text/html";
        assert!(has(&i, "content.charset_missing"));
        i.resp_body = b"<html><meta charset=\"utf-8\"></html>";
        assert!(!has(&i, "content.charset_missing"));
        assert!(has(
            &html(H, b"<html><meta charset=\"iso-8859-1\"></html>"),
            "content.charset_mismatch"
        ));
    }

    #[test]
    fn exposure_rules() {
        let mut i = input("HTTP 200\n", b"[core]\n\trepositoryformatversion = 0\n");
        i.url = "https://app.test/.git/config";
        i.content_type = "text/plain";
        assert!(has(&i, "exposure.file"));
        assert!(has(
            &html(
                H,
                b"<title>Prometheus Time Series Collection and Processing Server</title>"
            ),
            "exposure.panel"
        ));
        assert!(has(
            &input(HEAD, b"var db = 'https://myapp-1234.firebaseio.com';"),
            "exposure.cloud_endpoint"
        ));
        let mut i = input(
            "HTTP 404\n",
            b"<Error><Code>NoSuchBucket</Code><BucketName>x</BucketName></Error>",
        );
        i.status = 404;
        assert!(has(&i, "takeover.dangling"));
        let mut i = html(
            H,
            b"<h1>Application Trace</h1><h2>Requests to this Application</h2>",
        );
        i.url = "https://app.test/trace.axd";
        assert!(has(&i, "exposure.file"));
        i.url = "https://app.test/elmah.axd";
        i.resp_body = b"<title>Error log for /LM/W3SVC/1/ROOT on WEB01</title>";
        assert!(has(&i, "exposure.file"));
        assert!(has(
            &html(H, b"<div id=\"__asptrace\"><table>"),
            "exposure.panel"
        ));
    }

    fn titles(i: &ScanInput<'_>, rule: &str) -> Vec<String> {
        passive_scan(i)
            .into_iter()
            .filter(|x| x.rule_id == rule)
            .map(|x| x.title)
            .collect()
    }

    fn hit(i: &ScanInput<'_>, rule: &str) -> Issue {
        passive_scan(i)
            .into_iter()
            .find(|x| x.rule_id == rule)
            .unwrap_or_else(|| panic!("no {rule} issue"))
    }

    #[test]
    fn fingerprint_rules() {
        let i = input(
            "HTTP 200\nServer: nginx/1.25.3\nX-Powered-By: PHP/8.2.1\nSet-Cookie: laravel_session=abc; HttpOnly\n",
            b"{}",
        );
        let t = titles(&i, "tech.detected");
        for want in [
            "Technology: nginx 1.25.3",
            "Technology: PHP 8.2.1",
            "Technology: Laravel",
        ] {
            assert!(t.iter().any(|x| x == want), "{want} not in {t:?}");
        }
        let page = html(
            H,
            b"<meta name=\"generator\" content=\"WordPress 6.4.2\"><script src=\"/wp-includes/js/jquery/jquery.min.js?ver=3.7.1\"></script><div ng-version=\"17.0.1\"></div>",
        );
        let t = titles(&page, "tech.detected");
        for want in [
            "Technology: WordPress 6.4.2",
            "Technology: jQuery 3.7.1",
            "Technology: Angular 17.0.1",
        ] {
            assert!(t.iter().any(|x| x == want), "{want} not in {t:?}");
        }
        let t = titles(
            &input("HTTP 200\nServer: AcmeHTTPd/2.1\n", b""),
            "tech.detected",
        );
        assert!(
            t.iter().any(|x| x == "Technology: AcmeHTTPd 2.1"),
            "unknown versioned products are reported: {t:?}"
        );
        assert!(!has(
            &input("HTTP 200\nServer: frontend\n", b""),
            "tech.detected"
        ));
        let mut i = input(HEAD, b"");
        i.url = "https://app.test/login.aspx";
        let t = titles(&i, "tech.detected");
        assert!(t.iter().any(|x| x == "Technology: ASP.NET"), "{t:?}");
    }

    #[test]
    fn vulnjs_rules() {
        let page = html(
            H,
            b"<script src=\"https://code.jquery.com/jquery-1.8.3.min.js\"></script>",
        );
        let h = hit(&page, "vuln.js_library");
        assert!(
            h.title
                .starts_with("jquery 1.8.3 has 7 known vulnerabilities"),
            "{}",
            h.title
        );
        assert_eq!(h.dedup_key, "jquery@1.8.3");
        assert_eq!(h.severity, Severity::Medium);
        let mut js = input(HEAD, b"/*! jQuery v1.12.4 | (c) jQuery Foundation */");
        js.content_type = "application/javascript";
        js.url = "https://app.test/static/app.js";
        assert!(has(&js, "vuln.js_library"));
        js.resp_body = b"/*! jQuery v3.7.1 | (c) OpenJS Foundation */";
        assert!(!has(&js, "vuln.js_library"));
    }

    #[test]
    fn vulnjs_min_suffix_is_not_a_version() {
        let page = html(
            H,
            b"<script src=\"https://cdn.test/js/marked-0.3.0.min.js\"></script>",
        );
        let h = hit(&page, "vuln.js_library");
        assert!(h.title.starts_with("marked 0.3.0 has "), "{}", h.title);
        assert_eq!(h.dedup_key, "marked@0.3.0");
    }

    #[test]
    fn vulnjs_filename_extractors_match_extjs_without_slashes() {
        let scripts = builtin_scripts();
        let chunks = ENGINE
            .call_fn::<Array>(&mut Scope::new(), &scripts["vulnjs"], "filename_chunks", ())
            .expect("filename_chunks");
        for (index, chunk) in chunks.into_iter().enumerate() {
            let map = chunk.cast::<Map>();
            let re = map
                .get("re")
                .and_then(|v| v.clone().into_string().ok())
                .expect("re");
            assert!(
                !re.contains('/'),
                "filename_chunks[{index}] must not contain '/': {re}"
            );
        }

        let ext_all = html(H, b"<script src=\"/static/ext-all-4.2.1.js\"></script>");
        let h = hit(&ext_all, "vuln.js_library");
        assert_eq!(h.dedup_key, "ExtJS@4.2.1", "{}", h.title);

        let ext_base = html(H, b"<script src=\"ext-base-3.4.0.js\"></script>");
        let h = hit(&ext_base, "vuln.js_library");
        assert_eq!(h.dedup_key, "ExtJS@3.4.0", "{}", h.title);

        let unrelated = html(H, b"<script src=\"/static/my-ext-all-4.2.1.js\"></script>");
        assert!(
            !has(&unrelated, "vuln.js_library"),
            "anchored ^ext-all must not match my-ext-all"
        );
    }

    #[test]
    fn vuln_version_order() {
        let scripts = builtin_scripts();
        for (a, b, want) in [
            ("1.0.0", "1.0.0-beta", true),
            ("3.0.0-beta1", "3.0.0", false),
            ("1.10.0", "1.9.9", true),
            ("2.4.49", "2.4.50", false),
            ("1.2", "1.2.0", true),
        ] {
            let got = ENGINE
                .call_fn::<bool>(
                    &mut Scope::new(),
                    &scripts["vulnjs"],
                    "at_or_above",
                    (a.to_string(), b.to_string()),
                )
                .expect("at_or_above");
            assert_eq!(got, want, "at_or_above({a}, {b})");
        }
    }

    #[test]
    fn vulnserver_rules() {
        let h = hit(
            &input("HTTP 200\nServer: Apache/2.4.49 (Unix)\n", b""),
            "vuln.server_version",
        );
        assert!(
            h.title.starts_with("Apache HTTP Server 2.4.49 has "),
            "{}",
            h.title
        );
        assert_eq!(h.severity, Severity::High);
        assert_eq!(h.confidence, Confidence::Firm);
        let h = hit(
            &input("HTTP 200\nServer: Apache/2.4.49 (Debian)\n", b""),
            "vuln.server_version",
        );
        assert_eq!(h.confidence, Confidence::Tentative, "distro backports");
        let h = hit(
            &input("HTTP 200\nX-Powered-By: PHP/5.6.40\n", b""),
            "vuln.server_version",
        );
        assert_eq!(h.confidence, Confidence::Tentative, "all ranges assumed");
        assert!(!has(
            &input("HTTP 200\nServer: Apache/2.4\n", b""),
            "vuln.server_version"
        ));
    }

    #[test]
    fn large_inputs_stay_within_limits() {
        let mut body = String::from("<html><head>");
        for i in 0..150 {
            // Absolute third-party URLs take the longest path: host lists and every chunk.
            body.push_str(&format!(
                "<script src=\"https://cdn{i}.other.test/static/lib{i}.js\"></script>"
            ));
        }
        for i in 0..100 {
            body.push_str(&format!("<link rel=\"stylesheet\" href=\"/css/s{i}.css\">"));
        }
        body.push_str("</head></html>");
        let mut head = String::from(H);
        for i in 0..100 {
            head.push_str(&format!("Set-Cookie: c{i}=1\n"));
        }
        passive_scan(&html(&head, body.as_bytes()));
        let bundle = "var a=1;\n".repeat(116_000);
        let mut js = input(HEAD, bundle.as_bytes());
        js.url = "https://app.test/app.js";
        js.content_type = "application/javascript";
        passive_scan(&js);
    }

    #[test]
    fn hardened_html_page_is_clean() {
        let i = html(
            "HTTP 200\nContent-Type: text/html; charset=utf-8\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nPermissions-Policy: camera=()\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Embedder-Policy: require-corp\nCross-Origin-Resource-Policy: same-origin\n",
            b"<!doctype html><html><head><meta charset=\"utf-8\"></head><body><p>ok</p></body></html>",
        );
        assert!(rules(&i).is_empty(), "{:?}", rules(&i));
    }

    #[test]
    fn builtin_scripts_compile() {
        assert_eq!(
            Scanner::builtin().ids(),
            [
                "banners",
                "cache",
                "content",
                "cookies",
                "cors",
                "disclosure",
                "dom",
                "exposure",
                "fingerprint",
                "graphql",
                "headers",
                "html",
                "reflection",
                "secrets",
                "secrets_keyword",
                "serialization",
                "url",
                "vulnjs",
                "vulnserver",
            ]
        );
    }

    #[test]
    fn builtin_rules_cover_emitted_rules() {
        let ids: Vec<&str> = SCANNER.rules().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "auth.cleartext",
                "auth.oauth_password_grant",
                "banner.aspnet_version",
                "banner.backend_server",
                "banner.dangerous_methods",
                "banner.debug_header",
                "banner.heartbleed",
                "banner.in_page",
                "banner.server_version",
                "banner.x_powered_by",
                "cache.hit_authenticated",
                "cache.sensitive_cacheable",
                "cache.set_cookie_cacheable",
                "content.charset_mismatch",
                "content.charset_missing",
                "content.multiple_types",
                "content.type_mismatch",
                "content.type_missing",
                "cookie.duplicate",
                "cookie.no_samesite",
                "cookie.parent_domain",
                "cookie.password_value",
                "cookie.persistent_session",
                "cookie.shiro_remember_me",
                "cookie.user_controlled",
                "cookie.weak_flags",
                "cors.crossdomain_policy",
                "cors.null_origin",
                "cors.reflected_origin",
                "cors.unencrypted_origin",
                "cors.wildcard",
                "cors.wildcard_credentials",
                "disclosure.credit_card",
                "disclosure.debug_page",
                "disclosure.directory_listing",
                "disclosure.email",
                "disclosure.file_error",
                "disclosure.full_path",
                "disclosure.hash",
                "disclosure.password_in_js_log",
                "disclosure.private_ip",
                "disclosure.robots_txt",
                "disclosure.source_code",
                "disclosure.sourcemap",
                "disclosure.sql_error",
                "disclosure.ssn",
                "disclosure.stack_trace",
                "disclosure.suspicious_comment",
                "dom.postmessage_no_origin_check",
                "dom.prototype_pollution_gadget",
                "dom.source_sink",
                "exposure.cloud_endpoint",
                "exposure.file",
                "exposure.panel",
                "graphql.get_query",
                "graphql.introspection",
                "graphql.suggestions",
                "headers.clickjacking",
                "headers.csp_no_form_action",
                "headers.csp_report_only",
                "headers.csp_style_inline",
                "headers.csp_weak",
                "headers.hsts",
                "headers.no_csp",
                "headers.no_permissions_policy",
                "headers.no_xcto",
                "headers.referrer_policy_unsafe",
                "headers.site_isolation",
                "html.cross_domain_post",
                "html.cross_domain_script",
                "html.file_upload",
                "html.form_https_to_http",
                "html.form_no_csrf",
                "html.malicious_script",
                "html.mixed_content",
                "html.password_autocomplete",
                "html.password_cleartext",
                "html.password_get",
                "html.relative_stylesheet",
                "html.reverse_tabnabbing",
                "html.sri_missing",
                "redirect.big_body",
                "redirect.user_controlled",
                "referer.sensitive_leak",
                "reflection.charset",
                "reflection.html_attribute",
                "reflection.input_returned",
                "reflection.js_event",
                "request.sql_statement",
                "secret.assignment",
                "secret.aws_key",
                "secret.aws_secret",
                "secret.connection_string",
                "secret.gcp_key",
                "secret.jwk_private",
                "secret.jwks",
                "secret.jwt",
                "secret.jwt_alg_none",
                "secret.keyword",
                "secret.private_key",
                "secret.token",
                "serialization.jsf_viewstate",
                "serialization.object",
                "takeover.dangling",
                "tech.detected",
                "tls.unencrypted",
                "url.password_in_query",
                "url.sensitive_param",
                "url.session_id",
                "vuln.js_library",
                "vuln.server_version",
            ]
        );
        for rule in SCANNER.rules() {
            assert!(
                !rule.background.is_empty() && !rule.remediation.is_empty() && !rule.cwe.is_empty(),
                "{rule:?}"
            );
        }
    }

    #[test]
    fn aws_issue_carries_definition_and_marker() {
        let hits = passive_scan(&input(HEAD, b"key AKIAABCDEFGHIJKLMNOP"));
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(
            hit.rule.as_ref().expect("rule").name,
            "AWS access key disclosed"
        );
        assert_eq!(hit.confidence, Confidence::Certain);
        assert_eq!(hit.marker, "AKIAABCDEFGHIJKLMNOP");
        assert_eq!(hit.marker_part, MessagePart::Response);
    }

    #[test]
    fn script_confidence_overrides_rule_default() {
        const RULES: &str =
            r#"fn rules() { [#{ id: "x.y", name: "XY", severity: "low", confidence: "firm" }] }"#;
        let with = format!(
            r#"{RULES} fn scan(ex) {{ [#{{ rule: "x.y", severity: "low", title: "t", confidence: "tentative" }}] }}"#
        );
        let without = format!(
            r#"{RULES} fn scan(ex) {{ [#{{ rule: "x.y", severity: "low", title: "t" }}] }}"#
        );
        for (src, want) in [(with, Confidence::Tentative), (without, Confidence::Firm)] {
            let dir = ScriptDir::new("conf", &[("xy.rhai", &src)]);
            let (scanner, warnings) = Scanner::with_dir(&dir.0);
            assert!(warnings.is_empty(), "{warnings:?}");
            let out = scanner.scan(&input(HEAD, b""));
            let hit = out
                .issues
                .iter()
                .find(|x| x.rule_id == "x.y")
                .expect("x.y issue");
            assert_eq!(hit.confidence, want);
            assert_eq!(hit.rule.as_ref().expect("rule").name, "XY");
        }
    }

    #[test]
    fn bad_rules_entry_warns_and_script_still_scans() {
        let dir = ScriptDir::new(
            "badrules",
            &[(
                "bad.rhai",
                r#"fn rules() { [#{ id: "BAD", name: "x", severity: "low" }] } fn scan(ex) { [#{ rule: "bad.hit", severity: "low", title: "hit" }] }"#,
            )],
        );
        let (scanner, warnings) = Scanner::with_dir(&dir.0);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("rules():"), "{warnings:?}");
        let out = scanner.scan(&input(HEAD, b""));
        let hit = out
            .issues
            .iter()
            .find(|x| x.rule_id == "bad.hit")
            .expect("bad.hit issue");
        assert!(hit.rule.is_none());
        assert_eq!(hit.confidence, Confidence::Firm);
    }

    /// A fresh directory holding `files`; removed on drop.
    struct ScriptDir(PathBuf);

    impl ScriptDir {
        fn new(name: &str, files: &[(&str, &str)]) -> ScriptDir {
            let dir =
                std::env::temp_dir().join(format!("kage-scan-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create script dir");
            for (file, src) in files {
                std::fs::write(dir.join(file), src).expect("write script");
            }
            ScriptDir(dir)
        }
    }

    impl Drop for ScriptDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dir_scripts_add_override_and_warn() {
        let dir = ScriptDir::new(
            "dir",
            &[
                ("headers.rhai", "fn scan(ex) { [] }"),
                (
                    "custom.rhai",
                    r#"fn scan(ex) { if ex.url.contains("/admin") { [#{ rule: "custom.admin", severity: "low", title: "Admin path", evidence: ex.url, dedup_key: ex.url_template }] } else { [] } }"#,
                ),
                ("bad.rhai", "fn nope() {}"),
                ("Bad Name.rhai", "fn scan(ex) { [] }"),
            ],
        );
        let (scanner, warnings) = Scanner::with_dir(&dir.0);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        let ids = scanner.ids();
        assert!(
            ids.contains(&"custom") && ids.contains(&"headers"),
            "{ids:?}"
        );
        let mut i = input("HTTP 200\nContent-Type: text/html\n", b"<html></html>");
        i.content_type = "text/html; charset=utf-8";
        i.url = "https://app.test/admin";
        let out = scanner.scan(&i);
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        let rules: Vec<&str> = out.issues.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(rules, ["custom.admin"], "headers.no_csp is overridden");

        let (_, warnings) = Scanner::with_dir(&dir.0.join("missing"));
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn script_failures_are_reported_not_fatal() {
        let dir = ScriptDir::new(
            "fail",
            &[
                ("loop.rhai", "fn scan(ex) { loop {} }"),
                (
                    "badrule.rhai",
                    r#"fn scan(ex) { [#{ rule: "Bad Rule", severity: "low", title: "x" }] }"#,
                ),
            ],
        );
        let (scanner, warnings) = Scanner::with_dir(&dir.0);
        assert!(warnings.is_empty(), "{warnings:?}");
        let out = scanner.scan(&input(HEAD, br#"{"k":"AKIAABCDEFGHIJKLMNOP"}"#));
        let failed: Vec<&str> = out.errors.iter().map(|e| e.script.as_str()).collect();
        assert_eq!(failed, ["badrule", "loop"], "{:?}", out.errors);
        assert!(
            out.errors[0].message.starts_with("issue 0: "),
            "{:?}",
            out.errors
        );
        assert!(out.issues.iter().any(|x| x.rule_id == "secret.aws_key"));
    }

    #[test]
    fn wire_round_trip() {
        let mut buf = Vec::new();
        wire::encode_request(
            1,
            &input(HEAD, br#"{"k":"AKIAABCDEFGHIJKLMNOP"}"#),
            &mut buf,
        )
        .expect("encode 1");
        wire::encode_request(2, &input(HEAD, b""), &mut buf).expect("encode 2");
        let mut out = Vec::new();
        wire::serve(&Scanner::builtin(), Cursor::new(buf), &mut out).expect("serve");
        let mut rest = out.as_slice();
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().expect("len")) as usize;
            frames.push(wire::decode_response(&rest[4..4 + len]).expect("decode"));
            rest = &rest[4 + len..];
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id, 1);
        let aws = frames[0]
            .outcome
            .issues
            .iter()
            .find(|x| x.rule_id == "secret.aws_key")
            .expect("aws issue");
        assert_eq!(aws.marker, "AKIAABCDEFGHIJKLMNOP");
        assert_eq!(
            aws.rule.as_ref().map(|r| r.name.as_str()),
            Some("AWS access key disclosed")
        );
        assert_eq!(frames[1].id, 2);
        assert!(frames[1].outcome.issues.is_empty());
    }

    /// The string literals that open each `needle(` call in `src` (calls whose first argument
    /// is not a literal are skipped).
    fn first_literals<'a>(src: &'a str, needle: &str) -> Vec<&'a str> {
        let mut out = Vec::new();
        for (i, _) in src.match_indices(needle) {
            let rest = src[i + needle.len()..].trim_start();
            if let Some(lit) = rest.strip_prefix('"')
                && let Some(end) = lit.find('"')
            {
                out.push(&lit[..end]);
            }
        }
        out
    }

    /// Every `{{oast:<label>` label of `src`, cut at `}` or `.`.
    fn blind_labels(src: &str) -> Vec<&str> {
        src.match_indices("{{oast:")
            .map(|(i, m)| {
                let rest = &src[i + m.len()..];
                &rest[..rest.find(['}', '.']).unwrap_or(rest.len())]
            })
            .collect()
    }

    /// The prelude plus `name`'s script, compiled as the daemon does.
    fn check_ast(name: &str) -> (rhai::Engine, rhai::AST) {
        let mut engine = rhai::Engine::new();
        engine.set_max_expr_depths(128, 64);
        let src = ACTIVE_CHECKS
            .iter()
            .find(|c| c.name == name)
            .map_or("", |c| c.src);
        let ast = engine
            .compile(format!(
                "fn kg_strength() {{ \"medium\" }}\n{ACTIVE_PRELUDE}\n{src}"
            ))
            .expect("compiles");
        (engine, ast)
    }

    #[test]
    fn kg_under_is_exact_origin() {
        let (engine, ast) = check_ast("");
        let under = |url: &str| {
            engine
                .call_fn::<bool>(
                    &mut rhai::Scope::new(),
                    &ast,
                    "kg_under",
                    ("https://a.test".to_owned(), url.to_owned()),
                )
                .expect("call")
        };
        assert!(under("https://a.test/x?q"));
        assert!(under("https://a.test"));
        assert!(!under("https://a.test:8443/"));
        assert!(!under("https://a.test.evil/"));
    }

    #[test]
    fn crlf_unicode_payload_truncates_to_crlf() {
        let (engine, ast) = check_ast("crlf");
        let list = engine
            .call_fn::<rhai::Array>(&mut rhai::Scope::new(), &ast, "payloads", ("T".to_owned(),))
            .expect("payloads");
        let p = list[2].clone().cast::<rhai::Array>()[0]
            .clone()
            .cast::<String>();
        let mut bytes = Vec::new();
        let mut rest = p.as_str();
        while let Some(i) = rest.find('%') {
            bytes.push(u8::from_str_radix(&rest[i + 1..i + 3], 16).expect("hex"));
            rest = &rest[i + 3..];
            if !rest.starts_with('%') {
                break;
            }
        }
        let lows: Vec<u8> = String::from_utf8(bytes)
            .expect("utf8")
            .chars()
            .map(|c| (u32::from(c) & 0xff) as u8)
            .collect();
        assert_eq!(&lows[..2], &[0x0D, 0x0A]);
    }

    #[test]
    fn suspect_transforms_carry_fresh_tokens() {
        let (engine, ast) = check_ast("suspect-transform");
        let rows = engine
            .call_fn::<rhai::Array>(
                &mut rhai::Scope::new(),
                &ast,
                "transforms",
                ("kgL".to_owned(), "kgR".to_owned(), 3_i64, 4_i64),
            )
            .expect("transforms");
        let row = |i: usize| -> Vec<String> {
            rows[i]
                .clone()
                .cast::<rhai::Array>()
                .into_iter()
                .map(|v| v.cast::<String>())
                .collect()
        };
        for i in [0, 5, 6, 7, 8, 9] {
            let r = row(i);
            for s in &r[1..] {
                assert!(s.contains("kgL") && s.contains("kgR"), "{i}: {r:?}");
            }
        }
        assert!(row(9)[1].contains(">\u{338}"));
    }

    #[test]
    fn proto_inject_trims() {
        let (engine, ast) = check_ast("proto-pollution");
        let inject = |b: &str, v: &str| {
            engine
                .call_fn::<String>(
                    &mut rhai::Scope::new(),
                    &ast,
                    "inject",
                    (b.to_owned(), v.to_owned()),
                )
                .expect("inject")
        };
        let a = inject("{\"a\":1}\n", "510");
        assert_eq!(a, r#"{"a":1,"__proto__":{"status":510}}"#);
        assert!(serde_json::from_str::<serde_json::Value>(&a).is_ok());
        assert_eq!(inject("{ }", "1"), r#"{ "__proto__":{"status":1}}"#);
    }

    #[test]
    fn blind_rules_map_to_their_check() {
        for b in BLIND_RULES {
            assert!(check_of_rule(b.rule).is_some(), "{}", b.rule);
        }
        assert_eq!(check_of_rule("xxe-oob").expect("xxe").name, "xxe");
        assert_eq!(
            check_of_rule("ssrf-host").expect("host").name,
            "host-header"
        );
        assert!(check_of_rule("nope").is_none());
    }

    /// The stub `browser.trace` of a DOM check test: `(url, tok, post_message)` to its result.
    type TraceStub = std::sync::Arc<
        dyn Fn(String, String, bool) -> Result<rhai::Dynamic, Box<rhai::EvalAltResult>>
            + Send
            + Sync,
    >;

    #[derive(Clone)]
    struct Br(TraceStub);

    #[derive(Clone)]
    struct Sc;

    /// `name`'s check over the prelude with stub `browser` (`trace`) and `scan` (`points`: one
    /// query parameter `q`) namespaces and the hook stdlib.
    fn dom_check(name: &str, trace: TraceStub) -> (rhai::Engine, rhai::AST) {
        let (mut engine, ast) = check_ast(name);
        kage_hook::register_stdlib(&mut engine);
        engine.register_type::<Br>();
        engine.register_fn("trace", |b: &mut Br, url: String, tok: String, pm: bool| {
            (b.0)(url, tok, pm)
        });
        engine.register_type::<Sc>();
        engine.register_fn("points", |_: &mut Sc, _id: String| -> rhai::Dynamic {
            let mut p = rhai::Map::new();
            for (k, v) in [
                ("id", "query:q"),
                ("kind", "query"),
                ("name", "q"),
                ("value", "1"),
            ] {
                p.insert(k.into(), v.into());
            }
            let mut m = rhai::Map::new();
            m.insert("items".into(), vec![rhai::Dynamic::from_map(p)].into());
            rhai::Dynamic::from_map(m)
        });
        #[allow(deprecated)] // volatile upstream, not deprecated: how the namespaces resolve
        engine.on_var(move |var, _, _| match var {
            "browser" => Ok(Some(rhai::Dynamic::from(Br(std::sync::Arc::clone(&trace))))),
            "scan" => Ok(Some(rhai::Dynamic::from(Sc))),
            _ => Ok(None),
        });
        (engine, ast)
    }

    fn ex_map(url: &str, ct: &str) -> rhai::Map {
        let mut ex = rhai::Map::new();
        for (k, v) in [("id", "1-a"), ("method", "GET"), ("url", url), ("ct", ct)] {
            ex.insert(k.into(), v.into());
        }
        ex
    }

    fn run_check(
        engine: &rhai::Engine,
        ast: &rhai::AST,
        ex: rhai::Map,
    ) -> Result<Vec<rhai::Map>, String> {
        engine
            .call_fn::<rhai::Array>(&mut rhai::Scope::new(), ast, "check", (ex,))
            .map(|a| a.into_iter().map(|d| d.cast::<rhai::Map>()).collect())
            .map_err(|e| e.to_string())
    }

    fn field(m: &rhai::Map, k: &str) -> String {
        m.get(k).map(ToString::to_string).unwrap_or_default()
    }

    /// A trace result with one hit per `(sink, arg)` (tainted when the arg holds `tok`).
    fn traced(url: &str, tok: &str, hits: &[(&str, String)]) -> rhai::Dynamic {
        let hits: rhai::Array = hits
            .iter()
            .map(|(sink, arg)| {
                let mut h = rhai::Map::new();
                h.insert("sink".into(), (*sink).into());
                h.insert("arg".into(), arg.clone().into());
                h.insert("tainted".into(), arg.contains(tok).into());
                rhai::Dynamic::from_map(h)
            })
            .collect();
        let mut m = rhai::Map::new();
        m.insert("url".into(), url.into());
        m.insert("hits".into(), hits.into());
        m.insert("navigations".into(), rhai::Array::new().into());
        rhai::Dynamic::from_map(m)
    }

    fn call_error(code: &str) -> Box<rhai::EvalAltResult> {
        let mut m = rhai::Map::new();
        m.insert("code".into(), code.into());
        m.insert("message".into(), format!("{code} error").into());
        Box::new(rhai::EvalAltResult::ErrorRuntime(
            rhai::Dynamic::from_map(m),
            rhai::Position::NONE,
        ))
    }

    #[test]
    fn set_query_matches_encoded_keys_and_escapes_values() {
        let (engine, ast) = dom_check("", std::sync::Arc::new(|_, _, _| Ok(rhai::Dynamic::UNIT)));
        let set = |url: &str, name: &str, value: &str| {
            let mut ex = rhai::Map::new();
            ex.insert("url".into(), url.into());
            engine
                .call_fn::<String>(
                    &mut rhai::Scope::new(),
                    &ast,
                    "kg_set_query",
                    (ex, name.to_owned(), value.to_owned()),
                )
                .expect("kg_set_query")
        };
        assert_eq!(
            set("https://a.test/p?a%5Bb%5D=1&x=2", "a[b]", "v&w#z"),
            "https://a.test/p?a%5Bb%5D=v%26w%23z&x=2"
        );
        assert_eq!(
            set("https://a.test/p", "q", "<x>"),
            "https://a.test/p?q=<x>"
        );
    }

    #[test]
    fn dom_xss_files_query_and_fragment_hits() {
        let (engine, ast) = dom_check(
            "dom-xss",
            std::sync::Arc::new(|url: String, tok: String, _| {
                Ok(traced(&url, &tok, &[("innerHTML", url.clone())]))
            }),
        );
        let found =
            run_check(&engine, &ast, ex_map("https://a.test/p?q=1", "text/html")).expect("check");
        assert_eq!(found.len(), 2, "{found:?}");
        for f in &found {
            assert_eq!(field(f, "rule"), "dom-xss");
            assert_eq!(field(f, "url"), "https://a.test/p");
            assert!(
                field(f, "detail").starts_with("Proof: https://a.test/p"),
                "{f:?}"
            );
        }
        assert_eq!(field(&found[0], "title"), "DOM XSS in query parameter q");
        assert_eq!(field(&found[1], "title"), "DOM XSS in the URL fragment");
    }

    #[test]
    fn dom_xss_ignores_encoded_html_sink_values() {
        let (engine, ast) = dom_check(
            "dom-xss",
            std::sync::Arc::new(|url: String, tok: String, _| {
                let encoded = format!("&lt;fjdx{tok}&gt;");
                Ok(traced(&url, &tok, &[("innerHTML", encoded)]))
            }),
        );
        let found =
            run_check(&engine, &ast, ex_map("https://a.test/p?q=1", "text/html")).expect("check");
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn dom_redirect_probes_the_fragment() {
        let (engine, ast) = dom_check(
            "dom-redirect",
            std::sync::Arc::new(|url: String, tok: String, _| {
                let hits = match url.split_once('#') {
                    Some((_, target)) => vec![("navigate", target.to_owned())],
                    None => Vec::new(),
                };
                Ok(traced(&url, &tok, &hits))
            }),
        );
        let found =
            run_check(&engine, &ast, ex_map("https://a.test/p?q=1", "text/html")).expect("check");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(field(&found[0], "rule"), "dom-open-redirect");
        assert_eq!(
            field(&found[0], "title"),
            "DOM-based open redirect via the URL fragment"
        );
        assert!(
            field(&found[0], "evidence").starts_with("location.hash → navigate"),
            "{found:?}"
        );
    }

    #[test]
    fn postmessage_traces_the_html_page_itself() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
        let log = std::sync::Arc::clone(&seen);
        let (engine, ast) = dom_check(
            "postmessage",
            std::sync::Arc::new(move |url: String, tok: String, pm| {
                log.lock().unwrap().push((url.clone(), pm));
                Ok(traced(&url, &tok, &[]))
            }),
        );
        run_check(
            &engine,
            &ast,
            ex_map("https://a.test/app", "text/html; charset=utf-8"),
        )
        .expect("html");
        run_check(
            &engine,
            &ast,
            ex_map("https://a.test/api", "application/json"),
        )
        .expect("json");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("https://a.test/app".to_owned(), true),
                ("https://a.test/".to_owned(), true)
            ]
        );
    }

    #[test]
    fn dom_checks_skip_without_a_browser_and_raise_other_errors() {
        for name in ["dom-xss", "dom-redirect", "postmessage"] {
            let (engine, ast) = dom_check(
                name,
                std::sync::Arc::new(|_, _, _| Err(call_error("browser_unconfigured"))),
            );
            let found = run_check(&engine, &ast, ex_map("https://a.test/p?q=1", "text/html"));
            assert_eq!(found.expect(name).len(), 0, "{name}");
            let (engine, ast) = dom_check(
                name,
                std::sync::Arc::new(|_, _, _| Err(call_error("runtime"))),
            );
            let err = run_check(&engine, &ast, ex_map("https://a.test/p?q=1", "text/html"))
                .expect_err(name);
            assert!(err.contains("runtime"), "{name}: {err}");
        }
    }

    #[test]
    fn active_checks_compile() {
        let mut engine = rhai::Engine::new();
        // The limits of the daemon's script engine (kage-script).
        engine.set_max_expr_depths(128, 64);
        for c in ACTIVE_CHECKS {
            let src = format!(
                "fn kg_strength() {{ \"medium\" }}\n{ACTIVE_PRELUDE}\n{}",
                c.src
            );
            let ast = engine
                .compile(&src)
                .unwrap_or_else(|e| panic!("{}: {e}", c.name));
            assert!(
                ast.iter_functions()
                    .any(|f| f.name == "check" && f.params.len() == 1),
                "{} defines no fn check(ex)",
                c.name
            );
        }
    }

    #[test]
    fn active_check_rules_match_scripts() {
        use std::collections::HashSet;

        let mut names = HashSet::new();
        let mut rules = HashSet::new();
        for c in ACTIVE_CHECKS {
            assert!(names.insert(c.name), "check {} listed twice", c.name);
            for r in c.rules {
                assert!(rules.insert(*r), "rule {r} filed by two checks");
                assert!(
                    c.src.contains(&format!("\"{r}\"")) || c.src.contains(&format!("{{{{oast:{r}")),
                    "{}: rule {r} never filed",
                    c.name
                );
            }
            for call in ["kg_issue(", "kg_req_issue(", "kg_url_issue("] {
                for r in first_literals(c.src, call) {
                    assert!(c.rules.contains(&r), "{}: {r} is not in its rules", c.name);
                }
            }
        }
    }

    #[test]
    fn blind_labels_are_known() {
        for c in ACTIVE_CHECKS {
            for label in blind_labels(c.src) {
                assert!(
                    blind_rule(label).is_some(),
                    "{}: unknown blind rule {label}",
                    c.name
                );
                assert!(
                    c.rules.contains(&label),
                    "{}: {label} is not in its rules",
                    c.name
                );
            }
        }
        assert_eq!(
            blind_rule("ssrf-header.referer").map(|b| b.rule),
            Some("ssrf-header")
        );
        assert!(blind_rule("nope").is_none(), "unknown labels have no rule");
    }

    #[test]
    fn active_checks_only_access_supported_exchange_getters() {
        // Exact property getters on kage_script's Exchange custom type (excluding the
        // backward-compat `m` alias, which built-in checks must not depend on).
        const ALLOWED: &[&str] = &[
            "id", "url", "method", "status", "len", "tag", "parent", "ts", "ct", "origin", "host",
            "handle", "req", "resp",
        ];
        let re = regex::Regex::new(r"\bex\.([A-Za-z_][A-Za-z0-9_]*)").expect("regex");
        for (name, src) in std::iter::once(("prelude", ACTIVE_PRELUDE))
            .chain(ACTIVE_CHECKS.iter().map(|c| (c.name, c.src)))
        {
            for cap in re.captures_iter(src) {
                let prop = &cap[1];
                assert!(
                    ALLOWED.contains(&prop),
                    "{name} accesses unsupported Exchange property `ex.{prop}`"
                );
            }
        }
    }

    #[test]
    fn active_checks_run_against_strict_exchange_type() {
        #[derive(Clone)]
        struct StrictExchange {
            id: String,
            url: String,
            method: String,
            ct: String,
            host: String,
            origin: String,
        }

        #[derive(Clone)]
        struct StubScan;

        #[derive(Clone)]
        struct StubHistory;

        fn stub_probe_map() -> rhai::Dynamic {
            let mut m = rhai::Map::new();
            m.insert("x".into(), "2-a".into());
            m.insert("status".into(), 200_i64.into());
            m.insert("len".into(), 15_i64.into());
            m.insert("ms".into(), 5_i64.into());
            m.insert("url".into(), "https://a.test/app.php?q=1".into());
            let ct: rhai::Array = vec!["Content-Type".into(), "text/html".into()];
            m.insert("headers".into(), vec![rhai::Dynamic::from_array(ct)].into());
            m.insert("body".into(), "<html>ok</html>".into());
            rhai::Dynamic::from_map(m)
        }

        fn stub_headers() -> rhai::Array {
            vec![
                rhai::Dynamic::from_array(vec!["Cookie".into(), "sid=1".into()]),
                rhai::Dynamic::from_array(vec![
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ]),
            ]
        }

        let mut engine = rhai::Engine::new();
        engine.set_max_expr_depths(128, 64);
        kage_hook::register_stdlib(&mut engine);

        // Strict Exchange custom type: only canonical getters, intentionally NO `m` getter.
        engine.register_type_with_name::<StrictExchange>("Exchange");
        engine.register_get("id", |e: &mut StrictExchange| e.id.clone());
        engine.register_get("url", |e: &mut StrictExchange| e.url.clone());
        engine.register_get("method", |e: &mut StrictExchange| e.method.clone());
        engine.register_get("status", |_: &mut StrictExchange| 200_i64);
        engine.register_get("len", |_: &mut StrictExchange| 15_i64);
        engine.register_get("tag", |_: &mut StrictExchange| String::new());
        engine.register_get("parent", |_: &mut StrictExchange| String::new());
        engine.register_get("ts", |_: &mut StrictExchange| 0_i64);
        engine.register_get("ct", |e: &mut StrictExchange| e.ct.clone());
        engine.register_get("origin", |e: &mut StrictExchange| e.origin.clone());
        engine.register_get("host", |e: &mut StrictExchange| e.host.clone());
        engine.register_get("handle", |e: &mut StrictExchange| {
            format!("kage://ex/{}", e.id)
        });
        engine.register_get("req", |_: &mut StrictExchange| rhai::Map::new());
        engine.register_get("resp", |_: &mut StrictExchange| rhai::Map::new());

        engine.register_type::<StubScan>();
        engine.register_fn("points", |_: &mut StubScan, _id: String| -> rhai::Dynamic {
            let mut p = rhai::Map::new();
            for (k, v) in [
                ("id", "query:q"),
                ("kind", "query"),
                ("name", "q"),
                ("value", "1"),
            ] {
                p.insert(k.into(), v.into());
            }
            let mut m = rhai::Map::new();
            m.insert("items".into(), vec![rhai::Dynamic::from_map(p)].into());
            m.insert("headers".into(), stub_headers().into());
            rhai::Dynamic::from_map(m)
        });
        engine.register_fn("probe", |_: &mut StubScan, _id: String| stub_probe_map());
        engine.register_fn(
            "probe",
            |_: &mut StubScan, _id: String, _p: String, _v: String| stub_probe_map(),
        );
        engine.register_fn(
            "probe",
            |_: &mut StubScan, _id: String, _p: String, _v: String, _opts: rhai::Map| {
                stub_probe_map()
            },
        );
        engine.register_fn(
            "url_bypass",
            |_: &mut StubScan, _list: String, _opts: rhai::Map| -> rhai::Dynamic {
                let mut m = rhai::Map::new();
                m.insert("items".into(), rhai::Array::new().into());
                rhai::Dynamic::from_map(m)
            },
        );
        engine.register_fn(
            "xss_cheatsheet",
            |_: &mut StubScan, _cat: String, _opts: rhai::Map| -> rhai::Dynamic {
                let mut m = rhai::Map::new();
                m.insert("items".into(), rhai::Array::new().into());
                rhai::Dynamic::from_map(m)
            },
        );

        engine.register_type::<StubHistory>();
        engine.register_fn(
            "ls",
            |_: &mut StubHistory, _opts: rhai::Map| -> rhai::Dynamic {
                let mut m = rhai::Map::new();
                m.insert("items".into(), rhai::Array::new().into());
                rhai::Dynamic::from_map(m)
            },
        );
        engine.register_fn(
            "request",
            |_: &mut StubHistory, _id: String| -> rhai::Dynamic {
                let mut m = rhai::Map::new();
                m.insert("method".into(), "POST".into());
                m.insert("url".into(), "https://a.test/app.php?q=1".into());
                m.insert("headers".into(), stub_headers().into());
                m.insert("body".into(), "q=1".into());
                rhai::Dynamic::from_map(m)
            },
        );

        let trace: TraceStub =
            std::sync::Arc::new(|_, _, _| Err(call_error("browser_unconfigured")));
        engine.register_type::<Br>();
        engine.register_fn("trace", |b: &mut Br, url: String, tok: String, pm: bool| {
            (b.0)(url, tok, pm)
        });
        engine.register_fn("diff", |_a: String, _b: String| -> rhai::Dynamic {
            let mut m = rhai::Map::new();
            m.insert("similarity".into(), 1.0_f64.into());
            rhai::Dynamic::from_map(m)
        });

        #[allow(deprecated)] // volatile upstream, not deprecated: how the namespaces resolve
        engine.on_var(move |var, _, _| match var {
            "scan" => Ok(Some(rhai::Dynamic::from(StubScan))),
            "history" => Ok(Some(rhai::Dynamic::from(StubHistory))),
            "browser" => Ok(Some(rhai::Dynamic::from(Br(std::sync::Arc::clone(&trace))))),
            _ => Ok(None),
        });

        // Prove the stub rejects `ex.m` just like production Exchange without the alias.
        let probe_ast = engine.compile("fn f(ex) { ex.m }").expect("compile");
        let sample = StrictExchange {
            id: "1-a".into(),
            url: "https://a.test/app.php?q=1".into(),
            method: "GET".into(),
            ct: "text/html".into(),
            host: "a.test".into(),
            origin: "https://a.test".into(),
        };
        assert!(
            engine
                .call_fn::<String>(&mut rhai::Scope::new(), &probe_ast, "f", (sample,))
                .is_err(),
            "StrictExchange must not expose `m`"
        );

        for c in ACTIVE_CHECKS {
            let ast = engine
                .compile(format!(
                    "fn kg_strength() {{ \"medium\" }}\n{ACTIVE_PRELUDE}\n{}",
                    c.src
                ))
                .unwrap_or_else(|e| panic!("{} compile: {e}", c.name));
            for method in ["GET", "POST", "PUT"] {
                let ex = StrictExchange {
                    id: "1-a".into(),
                    url: "https://a.test/app.php?q=1".into(),
                    method: method.into(),
                    ct: "text/html".into(),
                    host: "a.test".into(),
                    origin: "https://a.test".into(),
                };
                engine
                    .call_fn::<rhai::Array>(&mut rhai::Scope::new(), &ast, "check", (ex,))
                    .unwrap_or_else(|e| panic!("{} ({method}) failed: {e}", c.name));
            }
        }
    }

    #[test]
    fn url_authority_validation_and_redirect_cases() {
        // Relative URL with `://` in query must not parse as absolute URL.
        assert_eq!(scheme_host("/login?next=https://evil.test/x"), None);
        assert_eq!(
            normalized_origin("/login?next=https://evil.test:8443/x"),
            None
        );
        assert_eq!(scheme_host("1http://app.test/"), None);

        // WHATWG backslash terminates authority before `@app.test`.
        assert_eq!(
            scheme_host(r"https://evil.test\@app.test/x"),
            Some(("https".into(), "evil.test".into()))
        );
        assert_eq!(
            normalized_origin(r"https://evil.test\@app.test/x"),
            Some("https://evil.test:443".into())
        );

        // Empty port falls back to default port; IPv6 valid/invalid forms.
        assert_eq!(
            normalized_origin("https://app.test:/"),
            Some("https://app.test:443".into())
        );
        assert_eq!(
            normalized_origin("http://app.test:/x"),
            Some("http://app.test:80".into())
        );
        assert_eq!(
            normalized_origin("https://[::1]:/"),
            Some("https://[::1]:443".into())
        );
        assert_eq!(
            normalized_origin("https://[::1]:8443/"),
            Some("https://[::1]:8443".into())
        );
        assert_eq!(normalized_origin("https://[::1]garbage/"), None);
        assert_eq!(normalized_origin("https://app.test:+443/"), None);
        assert_eq!(normalized_origin("https://::1:443/"), None);
        assert_eq!(scheme_host("https://"), None);
        assert_eq!(scheme_host("https://[::1"), None);
        assert_eq!(scheme_host("https://[]/"), None);

        // End-to-end reflection.rhai: relative redirect carrying a URL query param is NOT open redirect.
        let mut rel = input("HTTP 302\nLocation: /login?next=https://evil.test/x\n", b"");
        rel.status = 302;
        rel.url = "https://app.test/go?next=https://evil.test/x";
        assert!(!has(&rel, "redirect.user_controlled"));

        // Backslash bypass redirect IS detected as open redirect.
        let mut bs = input("HTTP 302\nLocation: https://evil.test\\@app.test\n", b"");
        bs.status = 302;
        bs.url = "https://app.test/go?next=https://evil.test%5C@app.test";
        assert!(has(&bs, "redirect.user_controlled"));
    }

    #[test]
    fn http_date_parsing_and_cookie_deletion() {
        // IMF-fixdate, PHP hyphenated, RFC 850 (2-digit year), and ANSI asctime().
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("Thu, 01-Jan-1970 00:00:01 GMT"), Some(1));
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(parse_http_date("Thursday, 01-Jan-70 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Monday, 01-Jan-00 00:00:00 GMT"),
            Some(946_684_800)
        );
        assert_eq!(
            parse_http_date("Wednesday, 01-Jan-69 00:00:00 GMT"),
            Some(3_124_224_000)
        );
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777)
        );
        assert_eq!(parse_http_date("Thu Jan  1 00:00:00 1970"), Some(0));
        assert_eq!(parse_http_date("not-a-date"), None);
        assert_eq!(parse_http_date("Thu, 30 Feb 1970 00:00:00 GMT"), None);
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 25:00:00 GMT"), None);

        // PHP cookie deletion via past Expires must suppress all active-cookie findings
        // (only tech.detected for PHPSESSID may fire, zero cookie.* rules).
        let mut php = input(
            "HTTP 200\nSet-Cookie: PHPSESSID=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/; Domain=.app.test\n",
            b"",
        );
        php.url = "https://www.app.test/logout";
        let php_cookie_rules: Vec<_> = rules(&php)
            .into_iter()
            .filter(|r| r.starts_with("cookie."))
            .collect();
        assert!(php_cookie_rules.is_empty(), "{php_cookie_rules:?}");

        // RFC 850 and asctime() past dates also treat cookie as deleted.
        let rfc850 = input(
            "HTTP 200\nSet-Cookie: sid=gone; Expires=Sunday, 06-Nov-94 08:49:37 GMT\n",
            b"",
        );
        assert!(rules(&rfc850).is_empty(), "{:?}", rules(&rfc850));
        let asctime = input(
            "HTTP 200\nSet-Cookie: sid=gone; Expires=Thu Jan  1 00:00:00 1970\n",
            b"",
        );
        assert!(rules(&asctime).is_empty(), "{:?}", rules(&asctime));

        // Max-Age takes precedence over Expires (RFC 6265 §5.3).
        let live = input(
            "HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT\n",
            b"",
        );
        assert!(has(&live, "cookie.persistent_session"));

        let killed = input(
            "HTTP 200\nSet-Cookie: sid=abc; Max-Age=0; Expires=Wed, 01 Jan 2099 00:00:00 GMT\n",
            b"",
        );
        assert!(rules(&killed).is_empty(), "{:?}", rules(&killed));

        // Future Expires is still persistent.
        let future = input(
            "HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 01 Jan 2099 00:00:00 GMT\n",
            b"",
        );
        assert!(has(&future, "cookie.persistent_session"));

        // Invalid Max-Age is ignored and falls back to past Expires.
        let bad_ma = input(
            "HTTP 200\nSet-Cookie: sid=deleted; Max-Age=abc; Expires=Thu, 01-Jan-1970 00:00:01 GMT\n",
            b"",
        );
        assert!(rules(&bad_ma).is_empty(), "{:?}", rules(&bad_ma));

        // Shiro rememberMe=deleteMe with past Expires still reports Shiro detection (and no other cookie.* rules).
        let shiro = input(
            "HTTP 200\nSet-Cookie: rememberMe=deleteMe; Expires=Thu, 01-Jan-1970 00:00:01 GMT\n",
            b"",
        );
        let shiro_cookie_rules: Vec<_> = rules(&shiro)
            .into_iter()
            .filter(|r| r.starts_with("cookie."))
            .collect();
        assert_eq!(shiro_cookie_rules, ["cookie.shiro_remember_me"]);
    }

    #[test]
    fn load_script_limits_and_vulnjs_override() {
        for (id, src) in BUILTIN {
            assert!(
                src.len() <= MAX_SOURCE_BYTES,
                "built-in {id} ({} bytes) exceeds MAX_SOURCE_BYTES ({MAX_SOURCE_BYTES})",
                src.len()
            );
        }
        let vulnjs_src = BUILTIN
            .iter()
            .find(|(id, _)| *id == "vulnjs")
            .expect("vulnjs")
            .1;
        let too_big = format!(
            "// {}\nfn scan(ex) {{ [] }}\n",
            "a".repeat(MAX_SOURCE_BYTES)
        );
        let dir = ScriptDir::new(
            "limits",
            &[
                ("vulnjs.rhai", vulnjs_src),
                ("empty.rhai", ""),
                ("huge.rhai", &too_big),
            ],
        );
        let (_, warnings) = Scanner::with_dir(&dir.0);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("empty.rhai")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("huge.rhai") && w.contains("exceeds")),
            "{warnings:?}"
        );
    }

    #[test]
    fn wire_rejects_oversized_request_caps_body_and_recovers_from_oversized_response() {
        // 1. encode_request validates all 5 fields before mutating `out`.
        let huge = vec![b'a'; wire::MAX_FRAME + 1];
        let mut buf = b"prefix".to_vec();
        let err = wire::encode_request(1, &input(HEAD, &huge), &mut buf)
            .expect_err("oversized resp_body must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(buf, b"prefix", "out must be untouched on error");

        // 2. exchange_map caps bodies at MAX_BODY_BYTES so worst-case 3x UTF-8 lossy expansion
        // stays below ENGINE's 8 MiB string limit.
        let invalid_utf8 = vec![0xFFu8; (3 << 20) + 128];
        let out = SCANNER.scan(&input(HEAD, &invalid_utf8));
        assert!(out.errors.is_empty(), "{:?}", out.errors);

        // 3. wire::serve replaces an oversized ScanResponse with a bounded ScriptError frame and
        // continues serving subsequent requests on the same stream. Each script stays under Rhai's
        // 1,000-entry aggregate map cap (300 × 3 keys = 900) while 9 scripts together serialize
        // past MAX_FRAME (16 MiB).
        let noisy_script = r#"
fn rules() {
    let pad = "0123456789";
    for i in 0..8 { pad += pad; }
    let ref_url = "https://example.test/" + pad;
    let refs = [ref_url, ref_url, ref_url, ref_url, ref_url, ref_url, ref_url, ref_url];
    [#{ id: "noisy.item", name: pad, severity: "info", background: pad, remediation: pad, references: refs }]
}
fn scan(ex) {
    if !ex.url.contains("/noisy") { return []; }
    let item = #{ rule: "noisy.item", severity: "info", title: "item" };
    let out = [];
    for i in 0..300 { out.push(item); }
    out
}
"#;
        let files: Vec<(String, &str)> = (1..=9)
            .map(|n| (format!("noisy{n}.rhai"), noisy_script))
            .collect();
        let file_refs: Vec<(&str, &str)> = files.iter().map(|(f, s)| (f.as_str(), *s)).collect();
        let dir = ScriptDir::new("noisy-wire", &file_refs);
        let (scanner, _) = Scanner::with_dir(&dir.0);

        let mut req_stream = Vec::new();
        let mut noisy_in = input(HEAD, b"");
        noisy_in.url = "https://app.test/noisy";
        wire::encode_request(1, &noisy_in, &mut req_stream).expect("encode 1");
        wire::encode_request(
            2,
            &input(HEAD, br#"{"k":"AKIAABCDEFGHIJKLMNOP"}"#),
            &mut req_stream,
        )
        .expect("encode 2");

        let mut resp_stream = Vec::new();
        wire::serve(&scanner, Cursor::new(req_stream), &mut resp_stream).expect("serve");

        let mut rest = resp_stream.as_slice();
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().expect("len")) as usize;
            assert!(len <= wire::MAX_FRAME);
            frames.push(wire::decode_response(&rest[4..4 + len]).expect("decode"));
            rest = &rest[4 + len..];
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id, 1);
        assert!(frames[0].outcome.issues.is_empty());
        assert_eq!(frames[0].outcome.errors.len(), 1);
        assert_eq!(frames[0].outcome.errors[0].script, "wire");
        assert!(
            frames[0].outcome.errors[0].message.contains("exceeds"),
            "{:?}",
            frames[0].outcome.errors[0]
        );
        assert_eq!(frames[1].id, 2);
        assert!(
            frames[1]
                .outcome
                .issues
                .iter()
                .any(|x| x.rule_id == "secret.aws_key"),
            "worker must keep serving request #2 after oversized response #1"
        );
    }

    #[test]
    fn nosqli_json_typing_rewrite_guard_and_occurrence() {
        let (mut engine, ast) = check_ast("nosqli");
        kage_hook::register_stdlib(&mut engine);

        let call_json_orig = |val: &str, json_string: Option<bool>| -> String {
            let mut p = rhai::Map::new();
            p.insert("value".into(), val.into());
            if let Some(js) = json_string {
                p.insert("json_string".into(), js.into());
            }
            engine
                .call_fn::<String>(&mut rhai::Scope::new(), &ast, "json_orig", (p,))
                .expect("json_orig")
        };

        // Explicit json_string takes precedence.
        assert_eq!(call_json_orig("42", Some(true)), "\"42\"");
        assert_eq!(call_json_orig("01234", Some(true)), "\"01234\"");
        assert_eq!(call_json_orig("true", Some(true)), "\"true\"");
        assert_eq!(call_json_orig("42", Some(false)), "42");
        assert_eq!(call_json_orig("true", Some(false)), "true");
        assert_eq!(call_json_orig("null", Some(false)), "null");

        // Fallback without json_string rejects leading-zero numbers and keeps valid RFC 8259
        // numbers/booleans/null unquoted.
        assert_eq!(call_json_orig("01234", None), "\"01234\"");
        assert_eq!(call_json_orig("-01", None), "\"-01\"");
        assert_eq!(call_json_orig("00", None), "\"00\"");
        assert_eq!(call_json_orig("0", None), "0");
        assert_eq!(call_json_orig("42", None), "42");
        assert_eq!(call_json_orig("-3.14e+2", None), "-3.14e+2");
        assert_eq!(call_json_orig("true", None), "true");
        assert_eq!(call_json_orig("false", None), "false");
        assert_eq!(call_json_orig("null", None), "null");
        assert_eq!(call_json_orig("alice", None), "\"alice\"");

        let call_rewrite = |q: &str, name: &str, occ: i64, suf: &str, val: &str| -> String {
            engine
                .call_fn::<String>(
                    &mut rhai::Scope::new(),
                    &ast,
                    "rewrite",
                    (
                        q.to_owned(),
                        name.to_owned(),
                        occ,
                        suf.to_owned(),
                        val.to_owned(),
                    ),
                )
                .expect("rewrite")
        };

        // Invalid %ZZ escape in unrelated key does not throw and is preserved.
        assert_eq!(
            call_rewrite("bad%ZZ=1&a=1&a=2", "a", 2, "%5B%24ne%5D", "tok"),
            "bad%ZZ=1&a=1&a%5B%24ne%5D=tok"
        );
        assert_eq!(
            call_rewrite("a=1&a=2&a=3", "a", 1, "%5B%24eq%5D", "1"),
            "a%5B%24eq%5D=1&a=2&a=3"
        );
        assert_eq!(
            call_rewrite("a=1&a=2&a=3", "a", 3, "%5B%24eq%5D", "3"),
            "a=1&a=2&a%5B%24eq%5D=3"
        );

        let call_occ = |id: &str, kind: &str, name: &str| -> i64 {
            let mut p = rhai::Map::new();
            p.insert("id".into(), id.into());
            p.insert("kind".into(), kind.into());
            p.insert("name".into(), name.into());
            engine
                .call_fn::<i64>(&mut rhai::Scope::new(), &ast, "point_occ", (p,))
                .expect("point_occ")
        };
        assert_eq!(call_occ("query:a", "query", "a"), 1);
        assert_eq!(call_occ("query:a#2", "query", "a"), 2);
        assert_eq!(call_occ("form:tag#3", "form", "tag"), 3);
        assert_eq!(call_occ("query:a#b#2", "query", "a#b"), 2);

        // End-to-end operator_hit on `query:a#2` proves line 51 accepts repeated query points
        // and targets only the 2nd occurrence.
        #[derive(Clone)]
        struct ProbeLog(std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>);
        engine.register_type::<ProbeLog>();
        engine.register_fn(
            "probe",
            |log: &mut ProbeLog,
             _id: String,
             pt: String,
             val: String,
             opts: rhai::Map|
             -> rhai::Dynamic {
                let path = opts
                    .get("path")
                    .map(ToString::to_string)
                    .unwrap_or_default();
                log.0.lock().unwrap().push((pt, val, path));
                let mut r = rhai::Map::new();
                r.insert("x".into(), "2-a".into());
                r.insert("status".into(), 200_i64.into());
                r.insert("body".into(), "ok".into());
                rhai::Dynamic::from_map(r)
            },
        );
        engine.register_fn("diff", |_a: String, _b: String| -> rhai::Dynamic {
            let mut m = rhai::Map::new();
            m.insert("similarity".into(), 1.0_f64.into());
            rhai::Dynamic::from_map(m)
        });
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_ref = std::sync::Arc::clone(&seen);
        #[allow(deprecated)]
        engine.on_var(move |var, _, _| match var {
            "scan" => Ok(Some(rhai::Dynamic::from(ProbeLog(std::sync::Arc::clone(
                &seen_ref,
            ))))),
            _ => Ok(None),
        });
        let mut ex = rhai::Map::new();
        ex.insert("id".into(), "1-a".into());
        ex.insert("url".into(), "https://app.test/find?a=1&a=2".into());
        let mut base = rhai::Map::new();
        base.insert("x".into(), "1-a".into());
        let mut pt = rhai::Map::new();
        pt.insert("id".into(), "query:a#2".into());
        pt.insert("kind".into(), "query".into());
        pt.insert("name".into(), "a".into());
        pt.insert("value".into(), "2".into());
        let _ = engine
            .call_fn::<rhai::Dynamic>(
                &mut rhai::Scope::new(),
                &ast,
                "operator_hit",
                (ex, base, pt, "tok".to_owned()),
            )
            .expect("operator_hit");
        let calls = seen.lock().unwrap();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0].2, "/find?a=1&a%5B%24ne%5D=tok");
        assert_eq!(calls[1].2, "/find?a=1&a%5B%24eq%5D=tokb");
        assert_eq!(calls[2].2, "/find?a=1&a%5B%24eq%5D=2");
    }

    /// What a pretend server answers to the value of its parameter: status, body, milliseconds.
    type Answer = (i64, String, i64);
    type Serve = dyn Fn(&str, usize) -> Answer + Send + Sync;

    /// Runs the check `name` on a parameter `value`; `server` gets the written value and the
    /// number of the request. Returns `rule confidence title` of each issue, and the values sent.
    fn run_against(
        name: &str,
        value: &'static str,
        server: impl Fn(&str, usize) -> Answer + Send + Sync + 'static,
    ) -> (Vec<String>, Vec<String>) {
        type Log = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;
        #[derive(Clone)]
        struct Server {
            answer: std::sync::Arc<Serve>,
            log: Log,
        }
        impl Server {
            fn probe(&self, written: &str) -> rhai::Map {
                let mut log = self.log.lock().unwrap();
                let n = log.len();
                let (status, body, ms) = (self.answer)(written, n);
                log.push((written.to_owned(), body.clone()));
                let mut r = rhai::Map::new();
                r.insert("x".into(), n.to_string().into());
                r.insert("status".into(), status.into());
                r.insert("ms".into(), ms.into());
                r.insert("headers".into(), rhai::Array::new().into());
                r.insert("body".into(), body.into());
                r
            }
        }

        let (mut engine, ast) = check_ast(name);
        kage_hook::register_stdlib(&mut engine);
        let log = Log::default();
        let scan = Server {
            answer: std::sync::Arc::new(server),
            log: std::sync::Arc::clone(&log),
        };
        engine.register_fn("points", move |_: &mut Server, _id: String| {
            let mut p = rhai::Map::new();
            for (k, v) in [
                ("id", "header:v"),
                ("kind", "header"),
                ("name", "v"),
                ("value", value),
            ] {
                p.insert(k.into(), v.into());
            }
            let mut m = rhai::Map::new();
            m.insert("items".into(), vec![rhai::Dynamic::from_map(p)].into());
            m
        });
        engine.register_fn("probe", move |s: &mut Server, _id: String| s.probe(value));
        // Fails like the runners when the answer takes longer than the timeout.
        fn timed(
            s: &Server,
            written: &str,
            timeout: i64,
        ) -> Result<rhai::Map, Box<rhai::EvalAltResult>> {
            let r = s.probe(written);
            if r["ms"].as_int().unwrap() >= timeout * 1000 {
                return Err("probe timed out".into());
            }
            Ok(r)
        }
        engine.register_fn(
            "probe",
            |s: &mut Server, _id: String, _point: String, written: String| timed(s, &written, 30),
        );
        engine.register_fn(
            "probe",
            |s: &mut Server, _id: String, _point: String, written: String, opts: rhai::Map| {
                let timeout = opts.get("timeout").map_or(30, |t| t.as_int().unwrap());
                timed(s, &written, timeout)
            },
        );
        let bodies = std::sync::Arc::clone(&log);
        engine.register_fn("diff", move |a: String, b: String| {
            let log = bodies.lock().unwrap();
            let body = |x: &str| &log[x.parse::<usize>().unwrap()].1;
            let mut m = rhai::Map::new();
            let similarity = if body(&a) == body(&b) { 1.0_f64 } else { 0.0 };
            m.insert("similarity".into(), similarity.into());
            m
        });
        #[allow(deprecated)] // volatile upstream, not deprecated: how the namespaces resolve
        engine.on_var(move |var, _, _| {
            Ok((var == "scan").then(|| rhai::Dynamic::from(scan.clone())))
        });

        let mut ex = rhai::Map::new();
        ex.insert("id".into(), "1-a".into());
        let issues = engine
            .call_fn::<rhai::Array>(&mut rhai::Scope::new(), &ast, "check", (ex,))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .into_iter()
            .map(|i| {
                let i = i.cast::<rhai::Map>();
                format!(
                    "{} {} {}",
                    field(&i, "rule"),
                    field(&i, "confidence"),
                    field(&i, "title")
                )
            })
            .collect();
        let sent = log.lock().unwrap().iter().map(|(w, _)| w.clone()).collect();
        (issues, sent)
    }

    /// Whether the apostrophes of `v` leave an SQL string open.
    fn open_quote(v: &str) -> bool {
        v.matches('\'').count() % 2 == 1
    }

    const SQL_ERROR: &str = "You have an error in your SQL syntax";

    const FIRM_ERROR: &str = "sqli-error firm SQL injection (error-based) in header v";
    const TENTATIVE_ERROR: &str = "sqli-error tentative SQL injection (error-based) in header v";
    const TENTATIVE_BOOLEAN: &str =
        "sqli-boolean tentative SQL injection (boolean-based) in header v";

    #[test]
    fn a_quote_error_cured_by_its_escape_is_firm_only_with_a_database_error() {
        // The second one is any parser that pairs quotes, such as Python's shlex.
        for (status, body, want) in [
            (200, SQL_ERROR, FIRM_ERROR),
            (500, "Internal error", TENTATIVE_ERROR),
        ] {
            let (issues, _) = run_against("sqli", "shoes", move |v, _| {
                if open_quote(v) {
                    (status, body.to_owned(), 5)
                } else {
                    (200, format!("results for {v}"), 5)
                }
            });
            assert_eq!(issues, [want], "{body}");
        }
    }

    #[test]
    fn a_delay_proves_what_a_bare_error_only_suggests() {
        let (issues, _) = run_against("sqli", "shoes", |v, _| {
            if open_quote(v) && !v.contains("-- -") {
                (500, "Internal error".to_owned(), 5)
            } else {
                (200, "results".to_owned(), 40 + asked_seconds(v) * 1000)
            }
        });
        assert_eq!(
            issues,
            ["sqli-time firm SQL injection (time-based) in header v"]
        );
    }

    #[test]
    fn a_fault_on_every_nth_request_is_never_firm() {
        for body in ["Internal error", SQL_ERROR] {
            for backends in 2..6 {
                for broken in 1..backends {
                    let (issues, _) = run_against("sqli", "5", move |_, n| {
                        if n % backends == broken {
                            (500, body.to_owned(), 5)
                        } else {
                            (200, "results".to_owned(), 5)
                        }
                    });
                    let named = body == SQL_ERROR;
                    assert!(
                        issues.iter().all(|i| named && i == TENTATIVE_ERROR),
                        "{broken} of {backends}: {issues:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_refusal_by_the_application_is_not_a_filter() {
        // The value is a key: no row, no access.
        let key = |v: &str, _: usize| {
            if v == "KEY" || v.ends_with("' AND '1'='1") {
                (200, "welcome".to_owned(), 5)
            } else {
                (403, r#"{"error":"invalid key"}"#.to_owned(), 5)
            }
        };
        let (issues, _) = run_against("sqli", "KEY", key);
        assert_eq!(issues, [TENTATIVE_BOOLEAN]);
        // A filter lets the harmless wrong value through.
        let (filtered, _) = run_against("sqli", "KEY", |v, _| {
            if v.contains("'1'='2") {
                (403, "Forbidden".to_owned(), 5)
            } else {
                (200, "welcome".to_owned(), 5)
            }
        });
        assert!(filtered.is_empty(), "{filtered:?}");
    }

    #[test]
    fn a_database_error_survives_a_refused_follow_up() {
        for status in [429, 403] {
            let (issues, _) = run_against("sqli", "shoes", move |v, _| {
                if open_quote(v) {
                    (500, SQL_ERROR.to_owned(), 5)
                } else if v.contains('\'') {
                    (status, "Slow down".to_owned(), 5)
                } else {
                    (200, "results".to_owned(), 5)
                }
            });
            assert_eq!(issues, [TENTATIVE_ERROR], "{status}");
        }
    }

    #[test]
    fn a_sleep_that_runs_once_per_row_is_confirmed() {
        for rows in [1, 5, 9] {
            let (issues, _) = run_against("sqli", "shoes", move |v, _| {
                (200, "ok".to_owned(), 40 + rows * asked_seconds(v) * 1000)
            });
            assert_eq!(
                issues,
                ["sqli-time firm SQL injection (time-based) in header v"],
                "{rows} rows"
            );
        }
    }

    #[test]
    fn one_slow_control_does_not_hide_a_delay() {
        for (check, rule) in TIMED {
            let after = std::sync::Mutex::new((false, false));
            let (issues, _) = run_against(check, "a", move |v, _| {
                let asked = asked_seconds(v);
                // The first answer after a delayed one comes late.
                let (last, spent) = &mut *after.lock().unwrap();
                let slow = *last && !*spent;
                *spent |= slow;
                *last = asked > 0;
                let ms = if slow { 700 } else { 50 + asked * 1000 };
                (200, "ok".to_owned(), ms)
            });
            assert_eq!(issues.len(), 1, "{check}: {issues:?}");
            assert!(issues[0].starts_with(&format!("{rule} firm")), "{issues:?}");
        }
    }

    #[test]
    fn a_quote_error_that_its_escape_does_not_cure_is_no_injection() {
        let (issues, _) = run_against("sqli", "shoes", |v, _| {
            if v.contains('\'') {
                (500, "Internal error".to_owned(), 5)
            } else {
                (200, "results".to_owned(), 5)
            }
        });
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn a_database_error_alone_is_tentative() {
        let (uncured, _) = run_against("sqli", "shoes", |v, _| {
            if v.contains('\'') {
                (500, SQL_ERROR.to_owned(), 5)
            } else {
                (200, "results".to_owned(), 5)
            }
        });
        // An error page that comes once, for whatever reason.
        let (once, _) = run_against("sqli", "shoes", |_, n| {
            if n == 1 {
                (500, SQL_ERROR.to_owned(), 5)
            } else {
                (200, "results".to_owned(), 5)
            }
        });
        for issues in [uncured, once] {
            assert_eq!(
                issues,
                ["sqli-error tentative SQL injection (error-based) in header v"]
            );
        }
    }

    #[test]
    fn an_expression_that_keeps_the_value_is_tentative() {
        // The page echoes the value and carries a timestamp.
        let page = |v: &str, n: usize, item: &str| {
            let at = 1_700_000_000 + n;
            (200, format!("<p>{v} at {at}: {item}</p>"), 5)
        };
        let (number, _) = run_against("sqli", "5", move |v, n| match v {
            "5" | "5-0" => page(v, n, "a shoe"),
            _ => page(v, n, "nothing"),
        });
        assert_eq!(
            number,
            ["sqli-boolean tentative SQL injection (arithmetic) in header v"]
        );
        let (text, _) = run_against("sqli", "shoe", move |v, n| match v {
            "shoe" | "shoe'||'" => page(v, n, "a shoe"),
            _ => page(v, n, "nothing"),
        });
        assert_eq!(
            text,
            ["sqli-boolean tentative SQL injection (string concatenation) in header v"]
        );
    }

    #[test]
    fn a_difference_must_repeat_and_come_from_the_application() {
        let (boolean, _) = run_against("sqli", "shoe", |v, _| {
            let item = if v.contains("'1'='2") {
                "nothing"
            } else {
                "a shoe"
            };
            (200, item.to_owned(), 5)
        });
        assert_eq!(
            boolean,
            ["sqli-boolean tentative SQL injection (boolean-based) in header v"]
        );
        let (blocked, _) = run_against("sqli", "shoe", |v, _| {
            if v.contains("'1'='2") {
                (403, "Request blocked".to_owned(), 5)
            } else {
                (200, "a shoe".to_owned(), 5)
            }
        });
        assert!(blocked.is_empty(), "{blocked:?}");
        let seen = std::sync::atomic::AtomicBool::new(false);
        let (once, _) = run_against("sqli", "shoe", move |v, _| {
            let first =
                v.contains("'1'='2") && !seen.swap(true, std::sync::atomic::Ordering::Relaxed);
            (200, if first { "nothing" } else { "a shoe" }.to_owned(), 5)
        });
        assert!(once.is_empty(), "{once:?}");
    }

    /// The seconds the payload asks one of the time functions to wait for.
    fn asked_seconds(v: &str) -> i64 {
        let re = regex::Regex::new(r"(?:SLEEP\(|sleep\(|sleep )([0-9]+)").expect("regex");
        let n: i64 = re.captures(v).map_or(0, |c| c[1].parse().expect("digits"));
        if n >= 1000 { n / 1000 } else { n }
    }

    const TIMED: [(&str, &str); 4] = [
        ("sqli", "sqli-time"),
        ("cmdi", "cmdi-time"),
        ("code-injection", "code-injection"),
        ("nosqli", "nosqli-time"),
    ];

    #[test]
    fn a_server_that_waits_as_asked_is_firm() {
        for (check, rule) in TIMED {
            let (issues, _) = run_against(check, "a", |v, n| {
                let jitter = i64::try_from(n % 7).unwrap() * 20;
                (200, "ok".to_owned(), 40 + jitter + asked_seconds(v) * 1000)
            });
            assert_eq!(issues.len(), 1, "{check}: {issues:?}");
            assert!(issues[0].starts_with(&format!("{rule} firm")), "{issues:?}");
        }
    }

    #[test]
    fn a_server_that_gets_slower_is_not_a_delay() {
        for (check, _) in TIMED {
            // Wherever in the run the slowdown begins, and for every fixed wait a filter adds.
            for start in 0..40 {
                let (issues, _) = run_against(check, "a", move |_, n| {
                    (200, "ok".to_owned(), if n < start { 40 } else { 5040 })
                });
                assert!(issues.is_empty(), "{check} from {start}: {issues:?}");
            }
            for wait in [3000, 5000, 6000, 10_000] {
                let (issues, _) = run_against(check, "a", move |v, _| {
                    let ms = if asked_seconds(v) > 0 { 40 + wait } else { 40 };
                    (200, "ok".to_owned(), ms)
                });
                assert!(issues.is_empty(), "{check} waiting {wait}: {issues:?}");
            }
        }
    }

    #[test]
    fn a_harmless_parameter_costs_few_requests() {
        let (issues, ignored) = run_against("sqli", "5", |_, _| (200, "ok".to_owned(), 5));
        assert!(issues.is_empty(), "{issues:?}");
        assert!(ignored.len() <= 19, "{}: {ignored:?}", ignored.len());
        let (issues, searched) = run_against("sqli", "5", |v, _| {
            let found = if v == "5" { "a shoe" } else { "nothing" };
            (200, found.to_owned(), 5)
        });
        assert!(issues.is_empty(), "{issues:?}");
        assert!(searched.len() <= 21, "{}: {searched:?}", searched.len());
    }
}
