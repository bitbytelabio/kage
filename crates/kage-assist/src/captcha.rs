//! 2Captcha API v2: the client, widget detection in HTML, and task objects.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Why a task produced no solution. The API key never appears here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SolveError {
    #[error("2Captcha {code}: {description}")]
    Api { code: String, description: String },
    #[error("2Captcha request failed: {0}")]
    Http(String),
    #[error("2Captcha did not solve the task within {0:?}")]
    Timeout(Duration),
    #[error("{0}")]
    Unsupported(String),
}

/// A solved task: its id (for reports), its `solution` and the reported cost.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Solved {
    pub task_id: u64,
    pub solution: Value,
    pub cost: String,
}

/// A 2Captcha API v2 client.
#[derive(Debug, Clone)]
pub struct TwoCaptcha {
    key: String,
    base: String,
    /// `Err` when the client could not be built: every call fails (never a default client,
    /// which would follow redirects and ignore the pinned addresses).
    http: Result<reqwest::Client, String>,
    /// Wait between two `getTaskResult` calls.
    pub poll: Duration,
    /// Longest wait for one task.
    pub deadline: Duration,
}

/// Most bytes read from one 2Captcha answer.
const MAX_CAPTCHA_BODY: usize = 1 << 20;

/// The 2Captcha HTTP client; with `pin`, `host` resolves only to those addresses.
fn captcha_http(pin: Option<(&str, &[std::net::SocketAddr])>) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    b.build().map_err(|e| format!("HTTP client: {e}"))
}

fn api_error(reply: &Value) -> Option<SolveError> {
    if reply.get("errorId").and_then(Value::as_i64).unwrap_or(0) == 0 {
        return None;
    }
    let f = |k: &str, d: &str| reply.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
    Some(SolveError::Api {
        code: f("errorCode", "ERROR_UNKNOWN"),
        description: f("errorDescription", ""),
    })
}

impl TwoCaptcha {
    /// Dials `host` only at `addrs` (vetted by the caller).
    #[must_use]
    pub fn pinned(mut self, host: &str, addrs: &[std::net::SocketAddr]) -> Self {
        self.http = captcha_http(Some((host, addrs)));
        self
    }

    /// A client of `base` (`https://api.2captcha.com`).
    pub fn new(key: &str, base: &str) -> Self {
        Self {
            key: key.trim().to_owned(),
            base: base.trim_end_matches('/').to_owned(),
            http: captcha_http(None),
            poll: Duration::from_secs(5),
            deadline: Duration::from_secs(180),
        }
    }

    async fn call(&self, method: &str, body: Value) -> Result<Value, SolveError> {
        let http = self
            .http
            .as_ref()
            .map_err(|e| SolveError::Http(e.clone()))?;
        let mut resp = http
            .post(format!("{}/{method}", self.base))
            .json(&body)
            .send()
            .await
            .map_err(|e| SolveError::Http(e.without_url().to_string()))?;
        let status = resp.status();
        // Read up to the cap: a larger answer is refused before it is buffered whole.
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| SolveError::Http(e.without_url().to_string()))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_CAPTCHA_BODY {
                return Err(SolveError::Http("response exceeded 1 MiB".to_owned()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            if let Ok(reply) = serde_json::from_slice::<Value>(&bytes)
                && let Some(err) = api_error(&reply)
            {
                return Err(err);
            }
            let snippet: String = String::from_utf8_lossy(&bytes).chars().take(300).collect();
            return Err(SolveError::Http(format!("HTTP {status}: {snippet}")));
        }
        let reply: Value = serde_json::from_slice(&bytes)
            .map_err(|e| SolveError::Http(format!("response JSON: {e}")))?;
        if let Some(err) = api_error(&reply) {
            return Err(err);
        }
        Ok(reply)
    }

    /// Submits `task` and polls until its solution is ready.
    pub async fn solve(&self, task: Value) -> Result<Solved, SolveError> {
        if self.key.is_empty() {
            return Err(SolveError::Api {
                code: "ERROR_KEY_NOT_SET".to_owned(),
                description: "no 2Captcha API key".to_owned(),
            });
        }
        let started = Instant::now();
        let created = self
            .call("createTask", json!({"clientKey": self.key, "task": task}))
            .await?;
        let task_id = created
            .get("taskId")
            .and_then(Value::as_u64)
            .ok_or_else(|| SolveError::Http("createTask returned no taskId".to_owned()))?;
        loop {
            tokio::time::sleep(self.poll).await;
            let res = self
                .call(
                    "getTaskResult",
                    json!({"clientKey": self.key, "taskId": task_id}),
                )
                .await?;
            if res.get("status").and_then(Value::as_str) == Some("ready") {
                return Ok(Solved {
                    task_id,
                    solution: res.get("solution").cloned().unwrap_or(Value::Null),
                    cost: res
                        .get("cost")
                        .map(|c| c.as_str().map_or_else(|| c.to_string(), str::to_owned))
                        .unwrap_or_default(),
                });
            }
            if started.elapsed() > self.deadline {
                return Err(SolveError::Timeout(self.deadline));
            }
        }
    }

    /// Reports whether the site accepted the answer of `task_id`.
    pub async fn report(&self, task_id: u64, correct: bool) -> Result<(), SolveError> {
        let method = if correct {
            "reportCorrect"
        } else {
            "reportIncorrect"
        };
        self.call(method, json!({"clientKey": self.key, "taskId": task_id}))
            .await
            .map(drop)
    }

    /// The account balance.
    pub async fn balance(&self) -> Result<f64, SolveError> {
        let v = self
            .call("getBalance", json!({"clientKey": self.key}))
            .await?;
        Ok(v.get("balance").and_then(Value::as_f64).unwrap_or(0.0))
    }
}

/// A captcha widget found in a page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Widget {
    /// `recaptcha`, `recaptcha-v3`, `turnstile`, `funcaptcha`, `geetest`, `mtcaptcha`,
    /// `friendly`, `yandex`, `hcaptcha`.
    pub kind: String,
    pub sitekey: String,
    #[serde(default)]
    pub enterprise: bool,
    #[serde(default)]
    pub invisible: bool,
    /// reCAPTCHA v3 / Turnstile action.
    #[serde(default)]
    pub action: String,
    /// FunCaptcha API subdomain.
    #[serde(default)]
    pub api_host: String,
}

#[derive(Clone, Copy)]
enum MatchScope {
    HtmlTag,
    JsCall,
}

struct Pattern {
    kind: &'static str,
    scope: MatchScope,
    re: Regex,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let tag = |kind, re: &str| Pattern {
        kind,
        scope: MatchScope::HtmlTag,
        re: Regex::new(re).expect("valid literal regex"),
    };
    let js = |kind, re: &str| Pattern {
        kind,
        scope: MatchScope::JsCall,
        re: Regex::new(re).expect("valid literal regex"),
    };
    vec![
        tag(
            "turnstile",
            r#"(?is)class=["'][^"']*cf-turnstile[^"']*["'][^>]*?data-sitekey=["']([0-9A-Za-z_-]+)["']"#,
        ),
        tag(
            "turnstile",
            r#"(?is)data-sitekey=["']([0-9A-Za-z_-]+)["'][^>]*?class=["'][^"']*cf-turnstile"#,
        ),
        js(
            "turnstile",
            r#"(?is)turnstile\.render\([^)]*?sitekey["']?\s*:\s*["']([0-9A-Za-z_-]+)["']"#,
        ),
        tag(
            "hcaptcha",
            r#"(?is)class=["'][^"']*h-captcha[^"']*["'][^>]*?data-sitekey=["']([0-9a-f-]{36})["']"#,
        ),
        tag(
            "recaptcha",
            r#"(?is)class=["'][^"']*g-recaptcha[^"']*["'][^>]*?data-sitekey=["']([0-9A-Za-z_-]{40})["']"#,
        ),
        tag(
            "recaptcha",
            r#"(?is)data-sitekey=["']([0-9A-Za-z_-]{40})["'][^>]*?class=["'][^"']*g-recaptcha"#,
        ),
        tag(
            "recaptcha-v3",
            r#"(?i)recaptcha/(?:api|enterprise)\.js\?[^"'\s>]*render=([0-9A-Za-z_-]{40})"#,
        ),
        js(
            "recaptcha-v3",
            r#"(?i)grecaptcha(?:\.enterprise)?\.execute\(\s*["']([0-9A-Za-z_-]{40})["']"#,
        ),
        tag("funcaptcha", r#"(?i)data-pkey=["']([0-9A-F-]{36})["']"#),
        tag(
            "funcaptcha",
            r#"(?i)arkoselabs\.com/v2/([0-9A-F-]{36})/api\.js"#,
        ),
        js(
            "geetest",
            r#"(?is)(?:captchaId|captcha_id)["']?\s*[:=]\s*["']([0-9a-f]{32})["']"#,
        ),
        js(
            "mtcaptcha",
            r#"(?is)["']?sitekey["']?\s*:\s*["'](MTPublic-[0-9A-Za-z]+)["']"#,
        ),
        tag(
            "friendly",
            r#"(?is)class=["'][^"']*frc-captcha[^"']*["'][^>]*?data-sitekey=["']([0-9A-Z]+)["']"#,
        ),
        tag(
            "yandex",
            r#"(?is)class=["'][^"']*smart-captcha[^"']*["'][^>]*?data-sitekey=["']([0-9A-Za-z_-]+)["']"#,
        ),
    ]
});

static RC_ENTERPRISE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)recaptcha/enterprise\.js").expect("valid literal regex"));
static RC_INVISIBLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)data-size=["']invisible["']"#).expect("valid literal regex")
});
static DATA_ACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)data-action=["']([^"']+)["']"#).expect("valid literal regex")
});
static JS_ACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[{,\s])["']?action["']?\s*:\s*["']([^"']+)["']"#)
        .expect("valid literal regex")
});
static ARKOSE_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://([a-z0-9.-]*arkoselabs\.com)").expect("valid literal regex")
});

fn find_matching_paren(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escape = false;
    for (i, &b) in bytes[open..].iter().enumerate() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn widget_scope<'a>(html: &'a str, m: regex::Match<'a>, scope: MatchScope) -> &'a str {
    match scope {
        MatchScope::HtmlTag => {
            let before = &html[..m.start()];
            if let Some(lt) = before.rfind('<')
                && !before[lt + 1..].contains('>')
            {
                let after = &html[m.end()..];
                let end = match after.find(['>', '<']) {
                    Some(i) if after.as_bytes()[i] == b'>' => m.end() + i + 1,
                    Some(i) => m.end() + i,
                    None => html.len(),
                };
                return &html[lt..end];
            }
            m.as_str()
        }
        MatchScope::JsCall => {
            if let Some(rel_open) = m.as_str().find('(')
                && let Some(end) = find_matching_paren(html, m.start() + rel_open)
            {
                return &html[m.start()..end];
            }
            m.as_str()
        }
    }
}

/// Captcha widgets in an HTML document (distinct by kind and sitekey).
pub fn detect(html: &str) -> Vec<Widget> {
    let mut out: Vec<Widget> = Vec::new();
    for p in PATTERNS.iter() {
        for c in p.re.captures_iter(html) {
            let m = c.get(0).expect("group 0 always matches");
            let key = c[1].to_owned();
            if out.iter().any(|w| w.sitekey == key) {
                continue;
            }
            let scope = widget_scope(html, m, p.scope);
            let mut w = Widget {
                kind: p.kind.to_owned(),
                sitekey: key,
                ..Widget::default()
            };
            if w.kind.starts_with("recaptcha") {
                w.enterprise = RC_ENTERPRISE.is_match(html);
                w.invisible = RC_INVISIBLE.is_match(scope);
            }
            if matches!(w.kind.as_str(), "turnstile" | "recaptcha" | "recaptcha-v3") {
                let action = match p.scope {
                    MatchScope::HtmlTag => DATA_ACTION.captures(scope),
                    MatchScope::JsCall => DATA_ACTION
                        .captures(scope)
                        .or_else(|| JS_ACTION.captures(scope)),
                };
                if let Some(a) = action {
                    w.action = a[1].to_owned();
                }
            }
            if w.kind == "funcaptcha"
                && let Some(h) = ARKOSE_HOST.captures(html)
            {
                w.api_host = h[1].to_owned();
            }
            out.push(w);
        }
    }
    out
}

/// The proxyless 2Captcha task of a token widget on `url`.
pub fn token_task(w: &Widget, url: &str, user_agent: &str) -> Result<Value, SolveError> {
    let mut t = Map::new();
    t.insert("websiteURL".to_owned(), json!(url));
    let mut ua = false;
    let ty = match w.kind.as_str() {
        "recaptcha" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            t.insert("isInvisible".to_owned(), json!(w.invisible));
            ua = true;
            if w.enterprise {
                if !w.action.is_empty() {
                    t.insert("pageAction".to_owned(), json!(w.action));
                }
                "RecaptchaV2EnterpriseTaskProxyless"
            } else {
                "RecaptchaV2TaskProxyless"
            }
        }
        "recaptcha-v3" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            t.insert(
                "pageAction".to_owned(),
                json!(if w.action.is_empty() {
                    "verify"
                } else {
                    &w.action
                }),
            );
            t.insert("minScore".to_owned(), json!(0.7));
            if w.enterprise {
                t.insert("isEnterprise".to_owned(), json!(true));
            }
            "RecaptchaV3TaskProxyless"
        }
        "turnstile" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            if !w.action.is_empty() {
                t.insert("action".to_owned(), json!(w.action));
            }
            "TurnstileTaskProxyless"
        }
        "funcaptcha" => {
            t.insert("websitePublicKey".to_owned(), json!(w.sitekey));
            if !w.api_host.is_empty() {
                t.insert("funcaptchaApiJSSubdomain".to_owned(), json!(w.api_host));
            }
            ua = true;
            "FunCaptchaTaskProxyless"
        }
        "geetest" => {
            t.insert("version".to_owned(), json!(4));
            t.insert(
                "initParameters".to_owned(),
                json!({"captcha_id": w.sitekey}),
            );
            ua = true;
            "GeeTestTaskProxyless"
        }
        "mtcaptcha" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            "MtCaptchaTaskProxyless"
        }
        "friendly" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            "FriendlyCaptchaTaskProxyless"
        }
        "yandex" => {
            t.insert("websiteKey".to_owned(), json!(w.sitekey));
            ua = true;
            "YandexSmartCaptchaTaskProxyless"
        }
        "hcaptcha" => {
            return Err(SolveError::Unsupported(
                "2Captcha does not solve hCaptcha".to_owned(),
            ));
        }
        other => {
            return Err(SolveError::Unsupported(format!(
                "unknown captcha type {other}"
            )));
        }
    };
    if ua && !user_agent.is_empty() {
        t.insert("userAgent".to_owned(), json!(user_agent));
    }
    t.insert("type".to_owned(), json!(ty));
    Ok(Value::Object(t))
}

/// Image task kinds.
pub const IMAGE_KINDS: &[&str] = &[
    "normal",
    "text",
    "grid",
    "coordinates",
    "rotate",
    "boundingbox",
    "drawaround",
    "audio",
];

/// The 2Captcha task of an image (or audio) captcha. `body` is base64; `extra` carries
/// `comment`/`question`, `instructions`, `numeric`, `lang`…
pub fn image_task(kind: &str, body: &str, extra: &Map<String, Value>) -> Result<Value, SolveError> {
    let need = |k: &str| -> Result<(), SolveError> {
        if extra
            .get(k)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(SolveError::Unsupported(format!(
                "{kind} captchas need `{k}`"
            )));
        }
        Ok(())
    };
    let mut t = extra.clone();
    let ty = match kind {
        "normal" => "ImageToTextTask",
        "text" => {
            need("comment")?;
            "TextCaptchaTask"
        }
        "grid" => {
            need("comment")?;
            "GridTask"
        }
        "coordinates" => "CoordinatesTask",
        "rotate" => "RotateTask",
        "boundingbox" => {
            need("comment")?;
            "BoundingBoxTask"
        }
        "drawaround" => {
            need("comment")?;
            "DrawAroundTask"
        }
        "audio" => {
            t.entry("lang".to_owned()).or_insert(json!("en"));
            "AudioTask"
        }
        other => {
            return Err(SolveError::Unsupported(format!(
                "image kind must be one of {IMAGE_KINDS:?}, got {other}"
            )));
        }
    };
    t.insert("type".to_owned(), json!(ty));
    if kind != "text" {
        t.insert("body".to_owned(), json!(body));
    }
    Ok(Value::Object(t))
}

/// The token in a solution (`token`, `gRecaptchaResponse`, …).
pub fn solution_token(solution: &Value) -> Option<String> {
    ["token", "gRecaptchaResponse", "captcha_output", "text"]
        .iter()
        .find_map(|k| solution.get(*k).and_then(Value::as_str))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_widgets() {
        let html = r#"<div class="cf-turnstile" data-sitekey="0x4AAAAAAABkMYinukE8nzY" data-action="login"></div>
            <div class="g-recaptcha" data-sitekey="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"></div>
            <script src="https://client-api.arkoselabs.com/v2/11111111-2222-3333-4444-555555555555/api.js"></script>
            <div class="h-captcha" data-sitekey="10000000-ffff-ffff-ffff-000000000001"></div>"#;
        let w = detect(html);
        let kinds: Vec<&str> = w.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(kinds, ["turnstile", "hcaptcha", "recaptcha", "funcaptcha"]);
        assert_eq!(w[0].action, "login");
        assert_eq!(w[2].action, "");
        assert!(!w[2].invisible);
        assert_eq!(w[3].api_host, "client-api.arkoselabs.com");
        let t = token_task(&w[0], "https://t.com/login", "UA").unwrap();
        assert_eq!(t["type"], "TurnstileTaskProxyless");
        assert_eq!(t["websiteKey"], "0x4AAAAAAABkMYinukE8nzY");
        assert!(token_task(&w[1], "u", "").is_err());
        assert_eq!(token_task(&w[3], "u", "UA").unwrap()["userAgent"], "UA");
    }

    #[test]
    fn detect_scopes_invisible_and_action_per_widget_and_keeps_enterprise_page_level() {
        let html = r#"
            <script src="https://www.google.com/recaptcha/enterprise.js"></script>
            <button data-action="unrelated">Click</button>
            <div data-size="invisible" data-action="checkout" class="g-recaptcha" data-sitekey="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh1"></div>
            <div class="g-recaptcha" data-sitekey="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh2"></div>
            <script>
                turnstile.render('#a', { sitekey: '0x4AAA111', action: 'signup' });
                turnstile.render('#b', { sitekey: '0x4AAA222' });
                grecaptcha.enterprise.execute('6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh3', { action: 'verify' });
                grecaptcha.enterprise.execute('6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh4', {});
            </script>
        "#;
        let w = detect(html);
        let by_key = |k: &str| w.iter().find(|x| x.sitekey == k).unwrap();

        let rc1 = by_key("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh1");
        assert!(rc1.enterprise);
        assert!(rc1.invisible);
        assert_eq!(rc1.action, "checkout");

        let rc2 = by_key("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh2");
        assert!(rc2.enterprise);
        assert!(!rc2.invisible);
        assert_eq!(rc2.action, "");

        let ts1 = by_key("0x4AAA111");
        assert_eq!(ts1.action, "signup");
        let ts2 = by_key("0x4AAA222");
        assert_eq!(ts2.action, "");

        let v3a = by_key("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh3");
        assert!(v3a.enterprise);
        assert!(!v3a.invisible);
        assert_eq!(v3a.action, "verify");

        let v3b = by_key("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKh4");
        assert!(v3b.enterprise);
        assert!(!v3b.invisible);
        assert_eq!(v3b.action, "");
    }

    #[test]
    fn image_tasks_check_inputs() {
        let none = Map::new();
        assert_eq!(
            image_task("normal", "AAAA", &none).unwrap()["type"],
            "ImageToTextTask"
        );
        assert!(image_task("grid", "AAAA", &none).is_err());
        assert!(image_task("nope", "AAAA", &none).is_err());
        assert_eq!(
            solution_token(&json!({"gRecaptchaResponse": "x"})).as_deref(),
            Some("x")
        );
    }

    #[tokio::test]
    async fn solves_against_a_fake_api() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut polls = 0;
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = c.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.starts_with("POST /createTask") {
                    r#"{"errorId":0,"taskId":7}"#.to_owned()
                } else {
                    polls += 1;
                    if polls < 2 {
                        r#"{"errorId":0,"status":"processing"}"#.to_owned()
                    } else {
                        r#"{"errorId":0,"status":"ready","solution":{"token":"T"},"cost":"0.00145"}"#.to_owned()
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let mut c = TwoCaptcha::new("k", &format!("http://{addr}"));
        c.poll = Duration::from_millis(5);
        let s = c
            .solve(json!({"type": "TurnstileTaskProxyless"}))
            .await
            .unwrap();
        assert_eq!((s.task_id, s.cost.as_str()), (7, "0.00145"));
        assert_eq!(solution_token(&s.solution).as_deref(), Some("T"));
    }

    #[tokio::test]
    async fn non_2xx_responses_fail_with_api_or_http_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = c.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status_line, body) = if req.starts_with("POST /getBalance") {
                    ("HTTP/1.1 500 Internal Server Error", "{}")
                } else if req.starts_with("POST /reportCorrect") {
                    (
                        "HTTP/1.1 400 Bad Request",
                        r#"{"errorId":1,"errorCode":"ERROR_TASKID","errorDescription":"bad id"}"#,
                    )
                } else {
                    ("HTTP/1.1 502 Bad Gateway", "upstream down")
                };
                let resp = format!(
                    "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let c = TwoCaptcha::new("k", &format!("http://{addr}"));
        match c.balance().await {
            Err(SolveError::Http(msg)) => assert!(msg.contains("500"), "{msg}"),
            other => panic!("expected Http error for 500 {{}}, got {other:?}"),
        }
        match c.report(1, true).await {
            Err(SolveError::Api { code, description }) => {
                assert_eq!(code, "ERROR_TASKID");
                assert_eq!(description, "bad id");
            }
            other => panic!("expected Api error for 400 with errorId!=0, got {other:?}"),
        }
        match c.report(1, false).await {
            Err(SolveError::Http(msg)) => {
                assert!(
                    msg.contains("502") && msg.contains("upstream down"),
                    "{msg}"
                );
            }
            other => panic!("expected Http error for 502 text, got {other:?}"),
        }
    }
}
