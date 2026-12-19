//! Received mail: parsing, and the fumi Pull API client.

use std::sync::LazyLock;
use std::time::Duration;

use mail_parser::{AddressList, MessageParser};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Longest stored header field, in characters.
const MAX_FIELD_CHARS: usize = 500;
/// Links kept per mail.
pub const MAX_LINKS: usize = 50;
/// Codes kept per mail.
pub const MAX_CODES: usize = 10;

static HREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#).expect("valid literal regex")
});
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://[^\s"'<>)\]]+"#).expect("valid literal regex"));
static CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{4,8}\b").expect("valid literal regex"));
static HTML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<!--.*?-->").expect("valid literal regex"));
static STYLE_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<style\b[^>]*>.*?</style\s*>").expect("valid literal regex")
});
static SCRIPT_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>.*?</script\s*>").expect("valid literal regex")
});
static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<[^>]*>").expect("valid literal regex"));

/// A parsed mail.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mail {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub message_id: String,
    /// The text part, or the HTML part with tags stripped.
    pub text: String,
    /// `text` was clipped to the `max_text` given to [`parse`].
    pub text_truncated: bool,
    pub html_present: bool,
    /// Distinct http(s) links in order of appearance (at most [`MAX_LINKS`]).
    pub links: Vec<String>,
    /// Distinct 4–8 digit numbers of the subject and text (at most [`MAX_CODES`]).
    pub codes: Vec<String>,
}

fn clip_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_owned(),
        None => s.to_owned(),
    }
}

fn render_addresses(a: Option<AddressList<'_>>) -> String {
    let Some(a) = a else { return String::new() };
    let parts: Vec<String> = a
        .mailboxes()
        .filter_map(|mb| {
            let email = mb.address().unwrap_or("").trim();
            match mb.name().map(str::trim).filter(|n| !n.is_empty()) {
                Some(name) if !email.is_empty() => Some(format!("{name} <{email}>")),
                Some(name) => Some(name.to_owned()),
                None if !email.is_empty() => Some(email.to_owned()),
                None => None,
            }
        })
        .collect();
    parts.join(", ")
}

fn push_distinct(out: &mut Vec<String>, v: String, max: usize) {
    if out.len() < max && !out.contains(&v) {
        out.push(v);
    }
}

/// Links and codes of a subject, text and optional HTML.
pub fn links_and_codes(
    subject: &str,
    text: &str,
    html: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut links = Vec::new();
    if let Some(html) = html {
        for c in HREF.captures_iter(html) {
            let href = c[1].trim().replace("&amp;", "&");
            if href.starts_with("http://") || href.starts_with("https://") {
                push_distinct(&mut links, href, MAX_LINKS);
            }
        }
    }
    for u in URL.find_iter(text) {
        push_distinct(&mut links, u.as_str().replace("&amp;", "&"), MAX_LINKS);
    }
    let mut codes = Vec::new();
    for c in CODE.find_iter(subject).chain(CODE.find_iter(text)) {
        push_distinct(&mut codes, c.as_str().to_owned(), MAX_CODES);
    }
    (links, codes)
}

/// Text of an HTML body: comments, style/script blocks and tags stripped, entities decoded,
/// whitespace collapsed.
pub fn html_text(html: &str) -> String {
    let t = HTML_COMMENT.replace_all(html, " ");
    let t = STYLE_BLOCK.replace_all(&t, " ");
    let t = SCRIPT_BLOCK.replace_all(&t, " ");
    let t = TAG.replace_all(&t, " ");
    t.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses a raw RFC 5322 message; the text is clipped to `max_text` bytes.
pub fn parse(raw: &[u8], max_text: usize) -> Mail {
    let Some(m) = MessageParser::default().parse(raw) else {
        return Mail::default();
    };
    let html = m.body_html(0).map(|h| h.into_owned());
    let mut text = m.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
    if text.trim().is_empty()
        && let Some(h) = &html
    {
        text = html_text(h);
    }
    let subject = clip_chars(m.subject().unwrap_or("").trim(), MAX_FIELD_CHARS);
    let (links, codes) = links_and_codes(&subject, &text, html.as_deref());
    let text_truncated = text.len() > max_text;
    if text_truncated {
        text.truncate(text.floor_char_boundary(max_text));
    }
    Mail {
        from: clip_chars(&render_addresses(m.from()), MAX_FIELD_CHARS),
        to: clip_chars(&render_addresses(m.to()), MAX_FIELD_CHARS),
        subject,
        message_id: clip_chars(m.message_id().unwrap_or("").trim(), MAX_FIELD_CHARS),
        text,
        text_truncated,
        html_present: html.is_some(),
        links,
        codes,
    }
}

/// The fumi API generation this client speaks: mail goes only to mailboxes a consumer
/// registered (`POST /v1/mailboxes`), each owned by that consumer.
pub const FUMI_API: i64 = 3;

/// One message of the fumi Pull API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FumiMessage {
    pub id: i64,
    /// The registered mailbox this copy belongs to.
    pub mailbox: String,
    /// `catchall` or `sink`.
    pub flow: String,
    pub envelope_to: String,
    pub envelope_from: String,
    pub header_to: String,
    /// The `Delivered-To` address.
    pub delivered_to: String,
    pub from_addr: String,
    pub message_id: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub links: Vec<String>,
    pub otps: Vec<String>,
    pub received_at: Value,
    /// Bytes of the original `.eml` ([`Fumi::raw`]); `None` when fumi could not keep it.
    pub raw_size: Option<i64>,
}

/// A page of fumi messages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FumiPage {
    pub messages: Vec<FumiMessage>,
    pub next_cursor: Option<i64>,
    pub has_more: bool,
}

/// What `GET /v1/health` says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FumiHealth {
    pub ok: bool,
    pub service: String,
    /// API generation; [`FUMI_API`] = consumer-owned mailboxes.
    pub api: i64,
    pub features: Vec<String>,
    /// Receiving domains, sorted; empty = any domain.
    pub domains: Vec<String>,
    /// Admin token only: all stored messages.
    pub pending: i64,
    /// Consumer token only.
    pub consumer: String,
    /// Messages still unacknowledged by this consumer.
    pub consumer_pending: i64,
}

impl FumiHealth {
    /// Whether fumi receives mail for `address` itself (catch-all). An address elsewhere, such
    /// as a bug-bounty alias, reaches fumi only as forwarded mail: its mailbox needs `sink`.
    pub fn receives(&self, address: &str) -> bool {
        let domain = address.rsplit_once('@').map_or(address, |(_, d)| d);
        self.domains.is_empty() || self.domains.iter().any(|d| d.eq_ignore_ascii_case(domain))
    }
}

/// A registered fumi mailbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FumiMailbox {
    pub address: String,
    /// Receives forwarded bug-bounty mail addressed to it.
    pub sink: bool,
    pub created_at: Value,
}

/// What `POST /v1/mailboxes` registers: a full `address`, or `local_part` on `domain` (fumi's
/// first receiving domain when `None`); neither = a random local part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct NewFumiMailbox<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_part: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<&'a str>,
    /// Receive forwarded mail for the address (required off fumi's receiving domains).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sink: bool,
}

/// fumi errors (the token never appears in them).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FumiError {
    #[error("fumi: {0}")]
    Http(String),
    /// A non-2xx answer; `code` is fumi's `error` code (empty when the body was not a fumi
    /// error), `message` its detail or the start of the body.
    #[error("fumi: HTTP {status}{}: {message}", if code.is_empty() { String::new() } else { format!(" {code}") })]
    Status {
        status: u16,
        code: String,
        message: String,
    },
}

impl FumiError {
    /// fumi's machine-readable error code (`address_taken`, `mailbox_not_found`, …).
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Status { code, .. } if !code.is_empty() => Some(code),
            _ => None,
        }
    }
}

/// The fumi Pull API client.
#[derive(Debug, Clone)]
pub struct Fumi {
    base: String,
    token: String,
    /// `Err` when the client could not be built: every call fails (never a default client,
    /// which would follow redirects and ignore the pinned addresses).
    http: Result<reqwest::Client, String>,
}

/// Most bytes read from one fumi API response (stops unbounded memory growth).
const MAX_FUMI_BODY: usize = 16 << 20;

/// The fumi HTTP client; with `pin`, `host` resolves only to those addresses. Redirects are
/// never followed so a 302 from the fumi URL cannot reach an unpinned or private host (DR-2).
fn fumi_http(pin: Option<(&str, &[std::net::SocketAddr])>) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    b.build().map_err(|e| format!("HTTP client: {e}"))
}

fn http_err(e: reqwest::Error) -> FumiError {
    FumiError::Http(e.without_url().to_string())
}

impl Fumi {
    pub fn new(base: &str, token: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            token: token.trim().to_owned(),
            http: fumi_http(None),
        }
    }

    /// Dials `host` only at `addrs` (vetted by the caller).
    #[must_use]
    pub fn pinned(mut self, host: &str, addrs: &[std::net::SocketAddr]) -> Self {
        self.http = fumi_http(Some((host, addrs)));
        self
    }

    fn client(&self) -> Result<&reqwest::Client, FumiError> {
        self.http.as_ref().map_err(|e| FumiError::Http(e.clone()))
    }

    /// `base` + `/v1/<segments>`, each segment percent-encoded.
    fn url(&self, segments: &[&str]) -> Result<url::Url, FumiError> {
        let mut url = url::Url::parse(&format!("{}/v1", self.base))
            .map_err(|e| FumiError::Http(format!("url: {e}")))?;
        url.path_segments_mut()
            .map_err(|()| FumiError::Http("url: cannot be a base".to_owned()))?
            .extend(segments);
        Ok(url)
    }

    /// Sends `req` with the token; returns the status and the body (at most [`MAX_FUMI_BODY`]).
    async fn send(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), FumiError> {
        let mut resp = req
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(http_err)?;
        let status = resp.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(http_err)? {
            if bytes.len().saturating_add(chunk.len()) > MAX_FUMI_BODY {
                return Err(FumiError::Http(format!(
                    "response exceeds {MAX_FUMI_BODY} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, bytes))
    }

    /// The error of a non-2xx answer: fumi's `{"error", "message"}`, else the body's start.
    fn status_error(status: reqwest::StatusCode, body: &[u8]) -> FumiError {
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let text = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(|s| s.chars().take(300).collect())
        };
        let (code, message) = match text("error") {
            Some(code) => (code, text("message").unwrap_or_default()),
            None => (
                String::new(),
                String::from_utf8_lossy(body).chars().take(300).collect(),
            ),
        };
        FumiError::Status {
            status: status.as_u16(),
            code,
            message,
        }
    }

    /// Sends `req` and decodes a 2xx JSON answer; also returns the status.
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<(reqwest::StatusCode, T), FumiError> {
        let (status, body) = self.send(req).await?;
        if !status.is_success() {
            return Err(Self::status_error(status, &body));
        }
        serde_json::from_slice(&body)
            .map(|v| (status, v))
            .map_err(|e| FumiError::Http(format!("bad JSON: {e}")))
    }

    pub async fn health(&self) -> Result<FumiHealth, FumiError> {
        let req = self.client()?.get(self.url(&["health"])?);
        self.call(req).await.map(|(_, h)| h)
    }

    /// This consumer's unacknowledged mail after `after_id` (the consumer cursor when `None`),
    /// oldest first; `mailbox` and `flow` narrow the page.
    pub async fn list(
        &self,
        after_id: Option<i64>,
        limit: u32,
        mailbox: Option<&str>,
        flow: Option<&str>,
    ) -> Result<FumiPage, FumiError> {
        let mut url = self.url(&["messages"])?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("limit", &limit.clamp(1, 100).to_string());
            if let Some(a) = after_id {
                q.append_pair("after_id", &a.to_string());
            }
            if let Some(m) = mailbox {
                q.append_pair("mailbox", m);
            }
            if let Some(f) = flow {
                q.append_pair("flow", f);
            }
        }
        let req = self.client()?.get(url);
        self.call(req).await.map(|(_, p)| p)
    }

    /// The original `.eml` of an unacknowledged message; `None` when fumi has none for it
    /// (`raw_not_found`, or the message is gone).
    pub async fn raw(&self, id: i64) -> Result<Option<Vec<u8>>, FumiError> {
        let req = self
            .client()?
            .get(self.url(&["messages", &id.to_string(), "raw"])?);
        let (status, body) = self.send(req).await?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(Self::status_error(status, &body));
        }
        Ok(Some(body))
    }

    /// Moves this consumer's cursor to `up_to_id` and deletes its mail up to there, in every
    /// mailbox: only ack ids read from an unfiltered [`Self::list`].
    pub async fn ack(&self, up_to_id: i64) -> Result<i64, FumiError> {
        let req = self
            .client()?
            .post(self.url(&["ack"])?)
            .json(&serde_json::json!({"up_to_id": up_to_id}));
        let (_, v): (_, Value) = self.call(req).await?;
        Ok(v.get("cursor").and_then(Value::as_i64).unwrap_or(up_to_id))
    }

    /// Registers a mailbox for this consumer; also returns whether it is new (`201`; `200`
    /// = this consumer already had it). `address_taken`: another consumer owns the address.
    pub async fn create_mailbox(
        &self,
        new: &NewFumiMailbox<'_>,
    ) -> Result<(FumiMailbox, bool), FumiError> {
        let req = self.client()?.post(self.url(&["mailboxes"])?).json(new);
        self.call(req)
            .await
            .map(|(status, m)| (m, status == reqwest::StatusCode::CREATED))
    }

    /// Deletes this consumer's mailbox and its mail; `false` when there was none.
    pub async fn delete_mailbox(&self, address: &str) -> Result<bool, FumiError> {
        let req = self.client()?.delete(self.url(&["mailboxes", address])?);
        let (status, body) = self.send(req).await?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(Self::status_error(status, &body));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "From: \"App\" <no-reply@app.example.com>\r\n\
To: alice@abc.oast.example, bob@abc.oast.example\r\n\
Subject: Verify your account\r\n\
Message-ID: <m1@app.example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=\"b1\"\r\n\
\r\n\
--b1\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Your code is 482913\r\n\
--b1\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Click <a href=\"https://app.example.com/verify?t=abc&amp;u=1\">verify</a></p>\r\n\
--b1--\r\n";

    #[test]
    fn parses_head_body_links_and_codes() {
        let m = parse(RAW.as_bytes(), 1 << 16);
        assert_eq!(m.subject, "Verify your account");
        assert_eq!(m.from, "App <no-reply@app.example.com>");
        assert_eq!(m.to, "alice@abc.oast.example, bob@abc.oast.example");
        assert!(m.text.contains("482913"));
        assert!(
            m.links
                .contains(&"https://app.example.com/verify?t=abc&u=1".to_owned()),
            "{:?}",
            m.links
        );
        assert_eq!(m.codes, ["482913"]);
        assert_eq!(parse(RAW.as_bytes(), 4).text, "Your");
        assert!(parse(RAW.as_bytes(), 4).text_truncated);
        assert!(!m.text_truncated);
        assert_eq!(parse(b"", 10), Mail::default());
    }

    #[test]
    fn html_only_mail_yields_its_code() {
        let raw = "From: no-reply@app.example.com\r\n\
To: alice@abc.oast.example\r\n\
Subject: Sign in\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><body><p>Your code: <b>123456</b></p></body></html>\r\n";
        let m = parse(raw.as_bytes(), 1 << 16);
        assert!(m.html_present);
        assert!(m.text.contains("123456"), "{:?}", m.text);
        assert_eq!(m.codes, ["123456"]);
    }

    #[test]
    fn html_text_strips_style_script_comments_and_decodes_entities_without_double_decoding() {
        let html = r#"<!doctype html>
<html>
<head>
<!-- comment with 111111 and 222222 -->
<STYLE type="text/css">
  body { color: #000000; background: #111111; border-color: #222222; }
  .a { color: #333333; } .b { color: #444444; } .c { color: #555555; }
  .d { color: #666666; } .e { color: #111827; } .f { color: #374151; }
  .g { color: #202124; } .h { color: #999999; }
</STYLE>
<script>
  var track = 888888;
</script>
</head>
<body>
  <p>Code:&nbsp;<b>482913</b> &lt;ok&gt; &quot;hi&quot; &#39;yo&#39; &apos;z&apos; &amp;lt;literal&amp;gt; A&amp;B</p>
</body>
</html>"#;
        let text = html_text(html);
        assert_eq!(
            text,
            r#"Code: 482913 <ok> "hi" 'yo' 'z' &lt;literal&gt; A&B"#
        );
        let (_, codes) = links_and_codes("Verify", &text, Some(html));
        assert_eq!(codes, ["482913"]);
    }

    #[test]
    fn parse_html_only_email_ignores_css_hex_colors_for_otp() {
        let raw = "From: auth@example.com\r\n\
To: user@example.com\r\n\
Subject: Verification code\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=\"b2\"\r\n\
\r\n\
--b2\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
   \r\n\
--b2\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><head><style>\
.c1{color:#000000}.c2{color:#111111}.c3{color:#222222}.c4{color:#333333}\
.c5{color:#444444}.c6{color:#555555}.c7{color:#666666}.c8{color:#111827}\
.c9{color:#374151}.c10{color:#202124}.c11{color:#777777}\
</style></head><body><p>Your code is 739104</p></body></html>\r\n\
--b2--\r\n";
        let m = parse(raw.as_bytes(), 8192);
        assert_eq!(m.text, "Your code is 739104");
        assert_eq!(m.codes, ["739104"]);
    }

    #[tokio::test]
    async fn fumi_client_speaks_api_v3() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let s2 = std::sync::Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = c.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = req.lines().next().unwrap_or_default().to_owned();
                let body_in = req.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
                s2.lock().unwrap().push(format!("{line} {body_in}"));
                let (status, ctype, body) = match line.split(' ').take(2).collect::<Vec<_>>()[..] {
                    ["GET", "/v1/health"] => (
                        "200 OK",
                        "application/json",
                        r#"{"ok":true,"service":"fumi","api":3,"features":["mailboxes"],"domains":["bitbytelab.dev"],"timestamp":1,"consumer":"kage","consumer_pending":1}"#,
                    ),
                    ["GET", p] if p.starts_with("/v1/messages?") => (
                        "200 OK",
                        "application/json",
                        r#"{"messages":[{"id":5,"mailbox":"k-1@bitbytelab.dev","flow":"catchall","envelope_to":"k-1@bitbytelab.dev","subject":"Code 1234","otps":["1234"],"links":[],"raw_size":12}],"next_cursor":5,"has_more":false}"#,
                    ),
                    ["GET", "/v1/messages/5/raw"] => {
                        ("200 OK", "message/rfc822", "Subject: x\r\n\r\n")
                    }
                    ["GET", "/v1/messages/6/raw"] => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"raw_not_found","message":"no original"}"#,
                    ),
                    ["POST", "/v1/mailboxes"] if body_in.contains("taken") => (
                        "409 Conflict",
                        "application/json",
                        r#"{"error":"address_taken","message":"owned by another consumer"}"#,
                    ),
                    ["POST", "/v1/mailboxes"] => (
                        "201 Created",
                        "application/json",
                        r#"{"address":"k-1@bitbytelab.dev","sink":false,"created_at":1}"#,
                    ),
                    ["DELETE", "/v1/mailboxes/k-1@bitbytelab.dev"] => (
                        "200 OK",
                        "application/json",
                        r#"{"deleted":"k-1@bitbytelab.dev"}"#,
                    ),
                    _ => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"mailbox_not_found","message":"no such mailbox"}"#,
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let f = Fumi::new(&format!("http://{addr}/"), "tok");
        let h = f.health().await.unwrap();
        assert_eq!((h.api, h.consumer.as_str()), (FUMI_API, "kage"));
        assert!(h.receives("a@BitByteLab.dev"));
        assert!(!h.receives("me+x@wearehackerone.com"));
        assert!(FumiHealth::default().receives("a@any.example"));

        let p = f
            .list(None, 500, Some("k-1@bitbytelab.dev"), None)
            .await
            .unwrap();
        assert_eq!(p.messages[0].mailbox, "k-1@bitbytelab.dev");
        assert_eq!(p.messages[0].raw_size, Some(12));
        assert_eq!(
            f.raw(5).await.unwrap().as_deref(),
            Some(&b"Subject: x\r\n\r\n"[..])
        );
        assert_eq!(f.raw(6).await.unwrap(), None);

        let (m, created) = f
            .create_mailbox(&NewFumiMailbox {
                local_part: Some("k-1"),
                ..NewFumiMailbox::default()
            })
            .await
            .unwrap();
        assert_eq!(
            (m.address.as_str(), m.sink, created),
            ("k-1@bitbytelab.dev", false, true)
        );
        let e = f
            .create_mailbox(&NewFumiMailbox {
                address: Some("taken@bitbytelab.dev"),
                sink: true,
                ..NewFumiMailbox::default()
            })
            .await
            .unwrap_err();
        assert_eq!(e.code(), Some("address_taken"));
        assert_eq!(
            e.to_string(),
            "fumi: HTTP 409 address_taken: owned by another consumer"
        );
        assert!(f.delete_mailbox("k-1@bitbytelab.dev").await.unwrap());
        assert!(!f.delete_mailbox("gone@bitbytelab.dev").await.unwrap());

        let lines = seen.lock().unwrap().clone();
        assert!(
            lines[1].starts_with("GET /v1/messages?limit=100&mailbox=k-1%40bitbytelab.dev "),
            "{lines:?}"
        );
        assert!(lines[4].ends_with(r#"{"local_part":"k-1"}"#), "{lines:?}");
        assert!(
            lines[5].ends_with(r#"{"address":"taken@bitbytelab.dev","sink":true}"#),
            "{lines:?}"
        );
    }
}
