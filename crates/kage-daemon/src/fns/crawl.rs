//! `job start crawl`: a breadth-first spider over the scope. Static mode fetches each page as
//! the session (recorded with origin `spider`, so it feeds the site map and the passive
//! scanner) and follows links, form targets, script-referenced paths, robots.txt and
//! sitemap.xml; browser mode loads each page in a kage browser profile (its XHR/fetch traffic
//! is recorded through the proxy) and reads links and forms from the live DOM. With `spa` the
//! browser explores app states: it clicks buttons and submits forms (never ones whose text
//! matches `avoid`) and follows client-side routes. `submit_forms` also POSTs the forms it
//! finds with default values.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use kage_proxy::ReplayMode;
use kage_script::{Args, CallError};
use regex::Regex;
use serde_json::{Value, json};
use url::Url;

use super::crawl_browser::{ActionRef, Allowed, CrawlPage, SpaFrontier, Work};
use super::http::{Draft, SendOpts, send_draft};
use super::jobs::finish;
use crate::daemon::Cx;
use crate::jobs::{self, Row};

/// Element texts never clicked by default (logouts and destructive actions).
pub(super) const DEFAULT_AVOID: &str =
    r"(?i)\b(log ?out|sign ?out|delete|remove|destroy|unsubscribe|deactivate|cancel)\b";

/// Response bytes parsed for links.
const MAX_PARSE: usize = 2 << 20;

/// Extensions fetched by nobody: their content has no links.
const SKIP_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "css", "woff", "woff2", "ttf", "otf",
    "eot", "mp4", "webm", "mp3", "wav", "avi", "mov", "zip", "gz", "tar", "7z", "rar", "exe",
    "dmg", "iso", "pdf",
];

static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:href|src|action|formaction|data-url|data-href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#).expect("attr regex")
});
static FORM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex"));
static INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(?:input|select|textarea)\b([^>]*)>").expect("input regex")
});
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(name|value|method|action|type)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#)
        .expect("named regex")
});
static JS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]((?:https?://[^"'`\s]+)|(?:/[A-Za-z0-9_\-./]*[A-Za-z0-9_\-/](?:\?[^"'`\s]*)?))["'`]"#).expect("js regex")
});
static LOC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<loc>\s*([^<\s]+)\s*</loc>").expect("loc regex"));

fn attr_map(tag: &str) -> Vec<(String, String)> {
    NAMED
        .captures_iter(tag)
        .map(|c| {
            let v = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map_or("", |m| m.as_str());
            (c[1].to_ascii_lowercase(), html_unescape(v))
        })
        .collect()
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// The absolute http(s) URLs a response links to (fragments dropped).
pub(crate) fn links(base: &Url, content_type: &str, body: &str) -> Vec<Url> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        let raw = html_unescape(raw.trim());
        if raw.is_empty()
            || raw.starts_with('#')
            || raw.starts_with("javascript:")
            || raw.starts_with("mailto:")
            || raw.starts_with("data:")
        {
            return;
        }
        if let Ok(mut u) = base.join(&raw)
            && matches!(u.scheme(), "http" | "https")
        {
            u.set_fragment(None);
            out.push(u);
        }
    };
    let ct = content_type.to_ascii_lowercase();
    let path = base.path().to_ascii_lowercase();
    if path.ends_with("/robots.txt") {
        for line in body.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                if matches!(k.as_str(), "allow" | "disallow" | "sitemap") {
                    push(v.trim().trim_end_matches('*').trim_end_matches('$'));
                }
            }
        }
        return out;
    }
    if path.ends_with(".xml") || ct.contains("xml") && body.contains("<loc>") {
        for c in LOC.captures_iter(body) {
            push(&c[1]);
        }
        return out;
    }
    if ct.contains("javascript") || ct.contains("json") || path.ends_with(".js") {
        for c in JS_PATH.captures_iter(body) {
            let p = &c[1];
            // Paths that look like files or routes, not "/" alone or regex fragments.
            if p.len() > 1 && !p.contains("//") || p.starts_with("http") {
                push(p);
            }
        }
        return out;
    }
    for c in ATTR.captures_iter(body) {
        push(
            c.get(1)
                .or_else(|| c.get(2))
                .or_else(|| c.get(3))
                .map_or("", |m| m.as_str()),
        );
    }
    // GET forms: their action with every named field at its default value.
    for f in FORM.captures_iter(body) {
        let attrs = attr_map(&f[1]);
        let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        if !get("method").is_none_or(|m| m.eq_ignore_ascii_case("get")) {
            continue;
        }
        let Ok(mut u) = base.join(&get("action").unwrap_or_default()) else {
            continue;
        };
        let mut pairs: Vec<(String, String)> = Vec::new();
        for i in INPUT.captures_iter(&f[2]) {
            let a = attr_map(&i[1]);
            let field = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            if let Some(name) = field("name")
                && !matches!(
                    field("type").as_deref(),
                    Some("submit" | "button" | "image" | "reset" | "file")
                )
            {
                pairs.push((name, field("value").unwrap_or_else(|| "test".to_owned())));
            }
        }
        if !pairs.is_empty() {
            u.query_pairs_mut().clear().extend_pairs(pairs);
        }
        u.set_fragment(None);
        if matches!(u.scheme(), "http" | "https") {
            out.push(u);
        }
    }
    out
}

/// The value a crawl fills into an empty field of `type`.
fn field_default(kind: &str) -> &'static str {
    match kind {
        "email" => "kage@example.com",
        "password" => "Kage-Test-1!",
        "number" | "range" => "1",
        "tel" => "5555555555",
        "url" => "https://example.com",
        "date" => "2024-01-01",
        "checkbox" | "radio" => "on",
        _ => "test",
    }
}

/// The POST forms of an HTML page: their target and their fields at default values,
/// urlencoded.
pub(crate) fn post_forms(base: &Url, content_type: &str, body: &str) -> Vec<(Url, String)> {
    if !content_type.to_ascii_lowercase().contains("html") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for f in FORM.captures_iter(body) {
        let attrs = attr_map(&f[1]);
        let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        if !get("method").is_some_and(|m| m.eq_ignore_ascii_case("post")) {
            continue;
        }
        let Ok(mut u) = base.join(&get("action").unwrap_or_default()) else {
            continue;
        };
        if !matches!(u.scheme(), "http" | "https") {
            continue;
        }
        u.set_fragment(None);
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for i in INPUT.captures_iter(&f[2]) {
            let a = attr_map(&i[1]);
            let field = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            let kind = field("type").unwrap_or_default().to_ascii_lowercase();
            if let Some(name) = field("name")
                && !matches!(
                    kind.as_str(),
                    "submit" | "button" | "image" | "reset" | "file"
                )
            {
                let value = field("value")
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| field_default(&kind).to_owned());
                form.append_pair(&name, &value);
            }
        }
        out.push((u, form.finish()));
    }
    out
}

/// The dedup key of a URL: origin, path and the sorted query parameter names (values differ
/// freely: `?id=1` and `?id=2` are the same page shape).
pub(crate) fn shape(u: &Url) -> String {
    let mut names: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    names.sort();
    names.dedup();
    format!(
        "{}://{}:{}{}?{}",
        u.scheme(),
        u.host_str().unwrap_or_default(),
        u.port_or_known_default().unwrap_or(0),
        u.path(),
        names.join("&")
    )
}

fn skipped(u: &Url) -> bool {
    u.path()
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.len() <= 5 && SKIP_EXT.contains(&ext.to_ascii_lowercase().as_str()))
        && u.path().contains('.')
}

/// The browser-side collector: links, form targets (GET forms with defaults) and same-origin
/// script sources of the live DOM.
const DOM_LINKS: &str = r#"(() => {
  const out = new Set();
  const add = (u) => { if (u.protocol === 'http:' || u.protocol === 'https:') { u.hash = ''; out.add(u.href); } };
  for (const a of document.querySelectorAll('a[href], area[href], link[href], iframe[src], frame[src], script[src]')) {
    try { add(new URL(a.href || a.src, location.href)); } catch (e) {}
  }
  for (const f of document.querySelectorAll('form')) {
    try {
      const u = new URL(f.getAttribute('action') || location.href, location.href);
      if ((f.method || 'get').toLowerCase() === 'get') {
        for (const el of f.elements) {
          if (el.name && !['submit','button','image','reset','file'].includes(el.type)) u.searchParams.set(el.name, el.value || 'test');
        }
      }
      add(u);
    } catch (e) {}
  }
  for (const el of document.querySelectorAll('[onclick], [data-href], [data-url]')) {
    const v = el.getAttribute('data-href') || el.getAttribute('data-url');
    if (v) { try { add(new URL(v, location.href)); } catch (e) {} }
  }
  return Array.from(out);
})()"#;

/// A crawl's frontier, saved as the job cursor.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct CrawlCursor {
    /// `(url, depth)` still to visit, in order.
    queue: Vec<(String, usize)>,
    /// URL shapes already queued.
    seen: Vec<String>,
    pages: usize,
    errors: usize,
    out_of_scope: usize,
    /// `(url, urlencoded body, depth)` of forms still to POST (`submit_forms`).
    #[serde(default)]
    posts: Vec<(String, String, usize)>,
    /// The SPA crawl's frontier (`spa`).
    #[serde(default)]
    spa: Option<SpaFrontier>,
}

struct Crawl {
    cx: Cx,
    job: i64,
    max_pages: usize,
    max_depth: usize,
    persona: Option<String>,
    profile: Option<String>,
    rps: Option<f64>,
    /// Hosts allowed when the scope has no includes.
    hosts: HashSet<String>,
    /// Browser mode explores app states.
    spa: bool,
    /// POST forms (static), submit non-GET forms (SPA).
    submit_forms: bool,
    /// Texts of elements and forms never acted on.
    avoid: Regex,
    /// Actions queued per state.
    max_actions: usize,
    /// The first request-budget refusal message: the crawl stops.
    budget_error: std::sync::Mutex<Option<String>>,
}

/// Summary of a crawl run and whether it stopped due to request budget exhaustion.
struct CrawlOutcome {
    result: Value,
    interrupted: bool,
}

/// The first queue of a crawl: every seed, then (`meta`) each new origin's robots.txt and
/// sitemap.xml, so those never use up `max_pages` before the seeds.
fn initial_queue(seeds: &[Url], meta: bool, seen: &mut HashSet<String>) -> VecDeque<(Url, usize)> {
    let mut queue = VecDeque::new();
    for s in seeds {
        if seen.insert(shape(s)) {
            queue.push_back((s.clone(), 0));
        }
    }
    if meta {
        let mut origins = HashSet::new();
        for s in seeds {
            if origins.insert(s.origin().ascii_serialization())
                && let (Ok(robots), Ok(sitemap)) = (s.join("/robots.txt"), s.join("/sitemap.xml"))
            {
                for u in [robots, sitemap] {
                    if seen.insert(shape(&u)) {
                        queue.push_back((u, 0));
                    }
                }
            }
        }
    }
    queue
}

/// Whether `e` is the request budget running out (its exit code, not its text).
fn budget_spent(e: &CallError) -> bool {
    e.exit == kage_rpc::exit::BUDGET
}

/// Whether `u` is in the crawl's reach: the scope's includes, else the seeds' hosts.
fn in_reach(cx: &Cx, hosts: &HashSet<String>, u: &Url) -> bool {
    let rules = cx.d.scope.rules();
    if rules.has_includes() {
        return rules.url_in(u.as_str());
    }
    u.host_str()
        .is_some_and(|h| hosts.contains(&h.to_ascii_lowercase()))
}

/// The work of a non-SPA crawl: a page fetched or loaded, or a form POSTed.
enum Item {
    Get(Url, usize),
    Post(Url, String, usize),
}

impl Crawl {
    fn allowed(&self, u: &Url) -> bool {
        in_reach(&self.cx, &self.hosts, u)
    }

    /// Whether an item that failed now failed because the job was cancelled or paused.
    fn cut_short(&self, cancel: &kage_proxy::CancellationToken) -> bool {
        cancel.is_cancelled() || self.cx.job.as_ref().is_some_and(|j| j.is_paused())
    }

    fn allowed_fn(&self) -> Allowed {
        let (cx, hosts) = (self.cx.clone(), self.hosts.clone());
        Arc::new(move |u: &Url| in_reach(&cx, &hosts, u))
    }

    /// Sends `u` statically (a GET, or a POST of `form`); returns its row, the links in it
    /// and its POST forms.
    async fn fetch(
        &self,
        u: &Url,
        depth: usize,
        form: Option<&str>,
    ) -> (Row, Vec<Url>, Vec<(Url, String)>) {
        let draft = match form {
            Some(body) => Draft {
                method: "POST".to_owned(),
                url: u.to_string(),
                headers: vec![(
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )],
                body: body.as_bytes().to_vec(),
                // Found on the target's pages: its `{{…}}` is not ours to fill in.
                recorded: true,
                ..Draft::default()
            },
            None => Draft {
                method: "GET".to_owned(),
                url: u.to_string(),
                recorded: true,
                ..Draft::default()
            },
        };
        let opts = SendOpts {
            persona: self.persona.clone(),
            mode: ReplayMode::Proxy,
            http: None,
            hooks: false,
            origin: kage_proxy::origin::SPIDER.to_owned(),
            timeout: Duration::from_secs(30),
            rps: self.rps,
            after_persona: None,
            raw_verbatim: false,
            refresh: true,
            profile: None,
        };
        let mut row = Row {
            words: if form.is_some() {
                format!("POST {u}")
            } else {
                u.to_string()
            },
            label: depth.to_string(),
            ..Row::default()
        };
        match send_draft(&self.cx, draft, opts).await {
            Ok((r, _, _)) => {
                let ct = r
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
                    .unwrap_or_default();
                let mut found = Vec::new();
                if (300..400).contains(&r.status)
                    && let Some(loc) = r
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("location"))
                    && let Ok(mut next) = u.join(&loc.value)
                    && matches!(next.scheme(), "http" | "https")
                {
                    next.set_fragment(None);
                    found.push(next);
                }
                let body = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_PARSE)]);
                found.extend(links(u, &ct, &body));
                let posts = if self.submit_forms {
                    post_forms(u, &ct, &body)
                } else {
                    Vec::new()
                };
                row.status = i64::from(r.status);
                row.length = i64::try_from(r.body.len()).unwrap_or(i64::MAX);
                row.wc = i64::try_from(body.split_whitespace().count()).unwrap_or(0);
                row.lc = i64::try_from(body.lines().count()).unwrap_or(0);
                row.ttfb_us = r.duration_ms.saturating_mul(1000);
                row.exchange = r.exchange_id.clone();
                row.extra = json!({"links": found.len(), "via": "static", "ct": ct}).to_string();
                (row, found, posts)
            }
            Err(e) => {
                if budget_spent(&e) {
                    self.budget_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_or_insert_with(|| e.message.clone());
                }
                row.error = e.message;
                (row, Vec::new(), Vec::new())
            }
        }
    }

    /// The request-budget error if a static send or a browser page's request hit the budget.
    fn budget_err(&self, page: Option<&CrawlPage>) -> Option<String> {
        self.budget_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| page.and_then(CrawlPage::budget_error))
    }

    /// Loads `u` in the crawl page and reads the DOM's links (and POST forms).
    async fn browse(
        &self,
        page: &CrawlPage,
        u: &Url,
        depth: usize,
    ) -> (Row, Vec<Url>, Vec<(Url, String)>) {
        let mut row = Row {
            words: u.to_string(),
            label: depth.to_string(),
            ..Row::default()
        };
        // The browser dials through the capture proxy, which never blocks: check here.
        if let Err(e) = crate::egress::check(&self.cx, u.as_str()).await {
            row.error = e.message;
            return (row, Vec::new(), Vec::new());
        }
        let (final_url, status, title) = match page.load(u.as_str()).await {
            Ok(l) => l,
            Err(e) => {
                row.error = e;
                return (row, Vec::new(), Vec::new());
            }
        };
        let found: Vec<Url> = match page.eval(DOM_LINKS).await {
            Ok(v) => super::crawl_browser::parse_http_links(&v),
            Err(e) => {
                row.error = e;
                Vec::new()
            }
        };
        let posts = match (self.submit_forms, Url::parse(&final_url)) {
            (true, Ok(base)) => {
                let html = page
                    .eval("document.documentElement.outerHTML")
                    .await
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                post_forms(&base, "text/html", &html)
            }
            _ => Vec::new(),
        };
        row.status = i64::from(status);
        row.extra =
            json!({"links": found.len(), "via": "browser", "final": final_url, "title": title})
                .to_string();
        (row, found, posts)
    }

    /// Saves the frontier so a paused or interrupted crawl resumes where it was.
    async fn save_cursor(&self, c: CrawlCursor) {
        let d = Arc::clone(&self.cx.d);
        let job = self.job;
        let v = serde_json::to_value(&c).unwrap_or_default();
        let _ = tokio::task::spawn_blocking(move || jobs::set_cursor(&d.state, job, &v)).await;
    }

    async fn add_row(&self, row: Row) {
        let d = Arc::clone(&self.cx.d);
        let job = self.job;
        let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d.state, job, &row)).await;
    }

    async fn run(
        self,
        seeds: Vec<Url>,
        cancel: kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let page = match &self.profile {
            Some(p) => {
                match CrawlPage::open(
                    &self.cx,
                    p,
                    self.allowed_fn(),
                    self.rps,
                    self.persona.clone(),
                )
                .await
                {
                    Ok(page) => Some(page),
                    Err(e) => {
                        return CrawlOutcome {
                            result: json!({"pages": 0, "errors": 1, "error": format!("browser profile {p}: {}", e.message)}),
                            interrupted: false,
                        };
                    }
                }
            }
            None => None,
        };
        let out = match &page {
            Some(page) if self.spa => self.run_spa(page, seeds, &cancel, resumed).await,
            _ => self.run_pages(page.as_ref(), seeds, &cancel, resumed).await,
        };
        if let Some(page) = page {
            page.close().await;
        }
        out
    }

    /// Breadth-first over pages (and POST forms with `submit_forms`).
    async fn run_pages(
        &self,
        page: Option<&CrawlPage>,
        seeds: Vec<Url>,
        cancel: &kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
        let mut posts: VecDeque<(Url, String, usize)> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();
        let (mut pages, mut errors, mut out_of_scope) = (0usize, 0usize, 0usize);
        if let Some(c) = resumed {
            seen.extend(c.seen);
            queue.extend(
                c.queue
                    .into_iter()
                    .filter_map(|(u, d)| Url::parse(&u).ok().map(|u| (u, d))),
            );
            posts.extend(
                c.posts
                    .into_iter()
                    .filter_map(|(u, b, d)| Url::parse(&u).ok().map(|u| (u, b, d))),
            );
            (pages, errors, out_of_scope) = (c.pages, c.errors, c.out_of_scope);
        }
        let enqueue = |seen: &mut HashSet<String>,
                       queue: &mut VecDeque<(Url, usize)>,
                       u: Url,
                       depth: usize| {
            if seen.insert(shape(&u)) {
                queue.push_back((u, depth));
            }
        };
        if pages == 0 && queue.is_empty() {
            queue = initial_queue(&seeds, self.profile.is_none(), &mut seen);
        }
        let snapshot = |queue: &VecDeque<(Url, usize)>,
                        posts: &VecDeque<(Url, String, usize)>,
                        seen: &HashSet<String>,
                        pages: usize,
                        errors: usize,
                        out_of_scope: usize| CrawlCursor {
            queue: queue.iter().map(|(u, d)| (u.to_string(), *d)).collect(),
            seen: seen.iter().cloned().collect(),
            pages,
            errors,
            out_of_scope,
            posts: posts
                .iter()
                .map(|(u, b, d)| (u.to_string(), b.clone(), *d))
                .collect(),
            spa: None,
        };
        let mut saved_at = pages;
        let mut budget_stop: Option<String> = None;
        loop {
            // Between pages: the last page's links are queued, so the frontier is whole.
            if pages >= saved_at + 25 {
                self.save_cursor(snapshot(&queue, &posts, &seen, pages, errors, out_of_scope))
                    .await;
                saved_at = pages;
            }
            if let Some(j) = &self.cx.job
                && j.gate().await.is_err()
            {
                break;
            }
            let item = match posts.pop_front() {
                Some((u, b, d)) => Item::Post(u, b, d),
                None => match queue.pop_front() {
                    Some((u, d)) => Item::Get(u, d),
                    None => break,
                },
            };
            let put_back = |queue: &mut VecDeque<(Url, usize)>,
                            posts: &mut VecDeque<(Url, String, usize)>,
                            item: Item| match item {
                Item::Get(u, d) => queue.push_front((u, d)),
                Item::Post(u, b, d) => posts.push_front((u, b, d)),
            };
            if cancel.is_cancelled() || pages >= self.max_pages {
                put_back(&mut queue, &mut posts, item);
                break;
            }
            pages += 1;
            let (row, found, forms, depth) = match &item {
                Item::Post(u, b, d) => {
                    let (r, f, p) = self.fetch(u, *d, Some(b)).await;
                    (r, f, p, *d)
                }
                Item::Get(u, d) => {
                    let (r, f, p) = match page {
                        Some(page) => self.browse(page, u, *d).await,
                        None => self.fetch(u, *d, None).await,
                    };
                    (r, f, p, *d)
                }
            };
            if self.cut_short(cancel) && !row.error.is_empty() {
                // Cut short by a cancel (a shutdown) or a pause: fetched again on resume.
                put_back(&mut queue, &mut posts, item);
                pages -= 1;
                if cancel.is_cancelled() {
                    break;
                }
                continue;
            }
            if let Some(err) = self.budget_err(page) {
                budget_stop = Some(err);
                if !row.error.is_empty() {
                    // Refused for the budget: put back so job.resume fetches it after raising the cap.
                    put_back(&mut queue, &mut posts, item);
                    pages -= 1;
                } else {
                    self.add_row(row).await;
                }
                break;
            }
            errors += usize::from(!row.error.is_empty());
            self.add_row(row).await;
            if depth >= self.max_depth {
                continue;
            }
            for f in found {
                if skipped(&f) {
                    continue;
                }
                if !self.allowed(&f) {
                    out_of_scope += 1;
                    continue;
                }
                enqueue(&mut seen, &mut queue, f, depth + 1);
            }
            for (u, body) in forms {
                if !self.allowed(&u) {
                    out_of_scope += 1;
                    continue;
                }
                if self.avoid.is_match(u.path()) || !seen.insert(format!("POST {}", shape(&u))) {
                    continue;
                }
                posts.push_back((u, body, depth + 1));
            }
        }
        self.save_cursor(snapshot(&queue, &posts, &seen, pages, errors, out_of_scope))
            .await;
        let mut summary = json!({"pages": pages, "errors": errors, "queued": queue.len() + posts.len(), "shapes": seen.len(), "out_of_scope_links": out_of_scope});
        let interrupted = if let Some(err) = budget_stop {
            summary["error"] = json!(err);
            true
        } else {
            false
        };
        CrawlOutcome {
            result: summary,
            interrupted,
        }
    }

    /// Queues a state's links (as pages) and actions; `replay` leads to it from `state_url`.
    #[allow(clippy::too_many_arguments)]
    fn expand_state(
        &self,
        f: &mut SpaFrontier,
        seen: &mut HashSet<String>,
        out_of_scope: &mut usize,
        state: &crate::fns::crawl_browser::PageState,
        state_url: &str,
        replay: &[ActionRef],
        depth: usize,
        with_links: bool,
        skip_links: &[Url],
    ) {
        // A state the crawl landed in outside its scope (a redirect, an SSO hop) is not acted on.
        if Url::parse(state_url).map_or(true, |u| !self.allowed(&u)) {
            *out_of_scope += 1;
            return;
        }
        if depth >= self.max_depth {
            return;
        }
        if with_links {
            let skip: HashSet<&Url> = skip_links.iter().collect();
            for u in &state.links {
                if !matches!(u.scheme(), "http" | "https") || skipped(u) || skip.contains(u) {
                    continue;
                }
                if !self.allowed(u) {
                    *out_of_scope += 1;
                    continue;
                }
                if seen.insert(shape(u)) {
                    f.work.push(Work::Page {
                        url: u.to_string(),
                        depth: depth + 1,
                    });
                }
            }
        }
        if replay.len() >= self.max_depth {
            return;
        }
        let mut n = 0;
        for a in &state.actions {
            if n >= self.max_actions {
                break;
            }
            if self.avoid.is_match(&a.text) || self.avoid.is_match(&a.sel) {
                continue;
            }
            if a.kind == "form" && a.method != "get" && !self.submit_forms {
                continue;
            }
            let key = format!("{} {}", state.key, a.sel);
            if f.queued.contains(&key) {
                continue;
            }
            f.queued.push(key);
            n += 1;
            f.work.push(Work::Action {
                state_url: state_url.to_owned(),
                replay: replay.to_vec(),
                action: a.clone(),
                depth: depth + 1,
            });
        }
    }

    /// Explores app states: pages load and expand; actions replay their path, act and expand
    /// what they lead to.
    async fn run_spa(
        &self,
        page: &CrawlPage,
        seeds: Vec<Url>,
        cancel: &kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let mut seen: HashSet<String> = HashSet::new();
        let (mut pages, mut errors, mut out_of_scope) = (0usize, 0usize, 0usize);
        let mut f = SpaFrontier::default();
        if let Some(c) = resumed {
            seen.extend(c.seen);
            f = c.spa.unwrap_or_default();
            (pages, errors, out_of_scope) = (c.pages, c.errors, c.out_of_scope);
        }
        if pages == 0 && f.work.is_empty() {
            for s in seeds {
                if seen.insert(shape(&s)) {
                    f.work.push(Work::Page {
                        url: s.to_string(),
                        depth: 0,
                    });
                }
            }
        }
        // Work is taken from the front: a breadth-first exploration.
        let mut work: VecDeque<Work> = f.work.drain(..).collect();
        let mut states: HashSet<String> = f.states.drain(..).collect();
        let save = |work: &VecDeque<Work>,
                    states: &HashSet<String>,
                    queued: &[String],
                    seen: &HashSet<String>,
                    pages: usize,
                    errors: usize,
                    out_of_scope: usize| CrawlCursor {
            seen: seen.iter().cloned().collect(),
            pages,
            errors,
            out_of_scope,
            spa: Some(SpaFrontier {
                work: work.iter().cloned().collect(),
                states: states.iter().cloned().collect(),
                queued: queued.to_vec(),
            }),
            ..CrawlCursor::default()
        };
        let mut saved_at = pages;
        let mut budget_stop: Option<String> = None;
        loop {
            if pages >= saved_at + 25 {
                self.save_cursor(save(
                    &work,
                    &states,
                    &f.queued,
                    &seen,
                    pages,
                    errors,
                    out_of_scope,
                ))
                .await;
                saved_at = pages;
            }
            if let Some(j) = &self.cx.job
                && j.gate().await.is_err()
            {
                break;
            }
            let Some(item) = work.pop_front() else {
                break;
            };
            if cancel.is_cancelled() || pages >= self.max_pages {
                work.push_front(item);
                break;
            }
            pages += 1;
            let row = match &item {
                Work::Page { url, depth } => {
                    let Ok(u) = Url::parse(url) else { continue };
                    let (row, _, _) = self.browse(page, &u, *depth).await;
                    if row.error.is_empty()
                        && let Ok(state) = page.snapshot().await
                        && states.insert(state.key.clone())
                    {
                        let state_url = state.url.clone();
                        self.expand_state(
                            &mut f,
                            &mut seen,
                            &mut out_of_scope,
                            &state,
                            &state_url,
                            &[],
                            *depth,
                            true,
                            &[],
                        );
                    }
                    row
                }
                Work::Action {
                    state_url,
                    replay,
                    action,
                    depth,
                } => {
                    let mut row = Row {
                        words: format!(
                            "{state_url} → {} {}",
                            action.kind,
                            if action.text.is_empty() {
                                &action.sel
                            } else {
                                &action.text
                            }
                        ),
                        label: depth.to_string(),
                        ..Row::default()
                    };
                    let acted = async {
                        page.load(state_url).await?;
                        for a in replay {
                            page.act(a).await?;
                        }
                        let before = page.snapshot().await?;
                        page.take_requests();
                        page.act(action).await?;
                        let after = page.snapshot().await?;
                        Ok::<_, String>((before, after))
                    };
                    match acted.await {
                        Ok((before, after)) => {
                            let requests = page.take_requests();
                            // The main document the action navigated to (0: none).
                            row.status = i64::from(page.main_status());
                            let new_state = states.insert(after.key.clone());
                            row.extra = json!({
                                "via": "spa",
                                "state": before.key,
                                "new_state": after.key,
                                "url": after.url,
                                "requests": requests.len(),
                                "endpoints": requests,
                            })
                            .to_string();
                            if new_state {
                                if after.url == *state_url {
                                    let mut path = replay.clone();
                                    path.push(action.clone());
                                    self.expand_state(
                                        &mut f,
                                        &mut seen,
                                        &mut out_of_scope,
                                        &after,
                                        state_url,
                                        &path,
                                        *depth,
                                        true,
                                        &before.links,
                                    );
                                } else {
                                    let url = after.url.clone();
                                    if let Ok(u) = Url::parse(&url) {
                                        seen.insert(shape(&u));
                                    }
                                    self.expand_state(
                                        &mut f,
                                        &mut seen,
                                        &mut out_of_scope,
                                        &after,
                                        &url,
                                        &[],
                                        *depth,
                                        true,
                                        &[],
                                    );
                                }
                            }
                        }
                        Err(e) => row.error = e,
                    }
                    row
                }
            };
            work.extend(f.work.drain(..));
            if self.cut_short(cancel) && !row.error.is_empty() {
                // Cut short by a cancel (a shutdown) or a pause: taken again on resume.
                work.push_front(item);
                pages -= 1;
                if cancel.is_cancelled() {
                    break;
                }
                continue;
            }
            if let Some(err) = self.budget_err(Some(page)) {
                budget_stop = Some(err);
                if !row.error.is_empty() {
                    work.push_front(item);
                    pages -= 1;
                } else {
                    self.add_row(row).await;
                }
                break;
            }
            errors += usize::from(!row.error.is_empty());
            self.add_row(row).await;
        }
        self.save_cursor(save(
            &work,
            &states,
            &f.queued,
            &seen,
            pages,
            errors,
            out_of_scope,
        ))
        .await;
        let mut summary = json!({"pages": pages, "errors": errors, "queued": work.len(), "states": states.len(), "shapes": seen.len(), "out_of_scope_links": out_of_scope});
        let interrupted = if let Some(err) = budget_stop {
            summary["error"] = json!(err);
            true
        } else {
            false
        };
        CrawlOutcome {
            result: summary,
            interrupted,
        }
    }
}

pub(super) fn start_crawl(
    cx: &Cx,
    a: &Args<'_>,
    resume: Option<jobs::Resume>,
) -> Result<Value, CallError> {
    let mut seeds = Vec::new();
    for s in a.strings("url").iter().flat_map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    }) {
        seeds.push(Url::parse(&s).map_err(|e| CallError::usage(format!("url {s:?}: {e}")))?);
    }
    let by_exchange = a.str("from").is_some() || a.get("ids").is_some() || a.str("host").is_some();
    for id in if by_exchange {
        super::jobs::targets(cx, a)?
    } else {
        Vec::new()
    } {
        let m = cx.d.traffic.meta(&id).map_err(crate::util::proxy_err)?;
        if let Ok(u) = Url::parse(&m.url) {
            seeds.push(u);
        }
    }
    if seeds.is_empty() {
        return Err(CallError::usage(
            "pass --url URL (or --from exchange ids / --host) to start crawling from",
        ));
    }
    if seeds
        .iter()
        .any(|u| !matches!(u.scheme(), "http" | "https"))
    {
        return Err(CallError::usage("crawl seeds must be http(s) URLs"));
    }
    let max_pages = usize::try_from(a.i64_or("max_pages", 200)?.clamp(1, 100_000)).unwrap_or(200);
    let profile = a.str("browser");
    let spa = a.bool("spa")?;
    if spa && profile.is_none() {
        return Err(CallError::usage(
            "spa explores app states in a browser: add --browser PROFILE",
        ));
    }
    let max_actions = a.i64_or("max_actions", 30)?;
    if !(1..=200).contains(&max_actions) {
        return Err(CallError::usage("max_actions is 1..=200"));
    }
    let avoid = a.str_or("avoid", DEFAULT_AVOID);
    let avoid = Regex::new(&avoid).map_err(|e| CallError::usage(format!("avoid: {e}")))?;
    let persona = a.str("persona");
    if let Some(p) = &persona
        && cx.d.traffic.sessions().snapshot(p).is_none()
    {
        return Err(CallError::not_found(format!("persona {p}")));
    }
    let crawl = Crawl {
        cx: cx.clone(),
        job: 0,
        max_pages,
        max_depth: usize::try_from(a.i64_or("max_depth", 5)?.clamp(0, 100)).unwrap_or(5),
        persona,
        profile,
        rps: Some(super::jobs::rps(cx, a)?),
        hosts: seeds
            .iter()
            .filter_map(|u| u.host_str().map(str::to_ascii_lowercase))
            .collect(),
        spa,
        submit_forms: a.bool("submit_forms")?,
        avoid,
        max_actions: usize::try_from(max_actions).unwrap_or(30),
        budget_error: std::sync::Mutex::new(None),
    };
    let spec = json!({"seeds": seeds.iter().map(Url::as_str).collect::<Vec<_>>(), "max_pages": max_pages, "browser": crawl.profile, "spa": spa});
    let job = jobs::Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "crawl",
            &cx.s.id,
            &a.str_or("label", ""),
            i64::try_from(max_pages).unwrap_or(0),
            &spec,
            &super::jobs::pool_of(cx, a)?,
        )
    })?;
    let (id, live) = (job.id, job.live);
    let resumed: Option<CrawlCursor> = job.cursor.and_then(|c| serde_json::from_value(c).ok());
    let mut crawl = Crawl { job: id, ..crawl };
    crawl.cx.job = Some(Arc::clone(&live.ctl));
    let d = Arc::clone(&cx.d);
    let session = cx.s.id.clone();
    tokio::spawn(async move {
        let cancel = live.cancel.clone();
        let outcome = crawl.run(seeds, cancel.clone(), resumed).await;
        let error = outcome.result["error"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let state = if cancel.is_cancelled() {
            "cancelled"
        } else if outcome.interrupted {
            "interrupted"
        } else if error.is_empty() {
            "done"
        } else {
            "failed"
        };
        let _ = tokio::task::spawn_blocking(move || {
            finish(&d, id, &session, state, &error, outcome.result);
        })
        .await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": max_pages}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_budget_code_stops_a_crawl() {
        assert!(!budget_spent(&CallError::runtime(
            "send: connect budget.example.com: refused"
        )));
        assert!(budget_spent(&CallError::budget(
            "request budget exhausted (1/1)"
        )));
    }

    #[test]
    fn seeds_come_before_robots_and_sitemaps() {
        let seeds = [
            Url::parse("https://t.test/a").unwrap(),
            Url::parse("https://t.test/b").unwrap(),
        ];
        let order = |meta: bool| -> Vec<String> {
            initial_queue(&seeds, meta, &mut HashSet::new())
                .into_iter()
                .map(|(u, _)| u.path().to_owned())
                .collect()
        };
        assert_eq!(order(true), ["/a", "/b", "/robots.txt", "/sitemap.xml"]);
        assert_eq!(order(false), ["/a", "/b"]);
    }

    fn strs(v: Vec<Url>) -> Vec<String> {
        v.into_iter().map(|u| u.to_string()).collect()
    }

    #[test]
    fn html_links_forms_and_scripts() {
        let base = Url::parse("https://t.test/app/page?x=1").unwrap();
        let html = r#"<a href="/a#top">a</a> <a href='b?q=1&amp;r=2'>b</a> <img src=c.png>
            <a href="javascript:void(0)">x</a> <a href="mailto:x@y">m</a>
            <form action="/search" method="get"><input name="q" value="shoes"><input type="submit" name="go"><select name="cat"></select></form>
            <form action="/login" method="post"><input name="u"></form>"#;
        assert_eq!(
            strs(links(&base, "text/html", html)),
            [
                "https://t.test/a",
                "https://t.test/app/b?q=1&r=2",
                "https://t.test/app/c.png",
                "https://t.test/search",
                "https://t.test/login",
                "https://t.test/search?q=shoes&cat=test"
            ]
        );
        let js = r#"fetch("/api/v1/users?id=" + id); const u = '/static/app.js'; x = "https://api.t.test/v2/items"; y = "/"; z = "a/b""#;
        assert_eq!(
            strs(links(&base, "application/javascript", js)),
            [
                "https://t.test/api/v1/users?id=",
                "https://t.test/static/app.js",
                "https://api.t.test/v2/items"
            ]
        );
    }

    #[test]
    fn robots_sitemaps_shapes_and_skips() {
        let base = Url::parse("https://t.test/robots.txt").unwrap();
        let robots =
            "User-agent: *\nDisallow: /admin/*\nAllow: /public$\nSitemap: https://t.test/sm.xml\n";
        assert_eq!(
            strs(links(&base, "text/plain", robots)),
            [
                "https://t.test/admin/",
                "https://t.test/public",
                "https://t.test/sm.xml"
            ]
        );
        let sm = Url::parse("https://t.test/sm.xml").unwrap();
        assert_eq!(
            strs(links(
                &sm,
                "application/xml",
                "<urlset><url><loc> https://t.test/p1 </loc></url></urlset>"
            )),
            ["https://t.test/p1"]
        );
        let a = Url::parse("https://t.test/p?id=1&x=2").unwrap();
        let b = Url::parse("https://t.test/p?x=9&id=3").unwrap();
        assert_eq!(shape(&a), shape(&b));
        assert_ne!(
            shape(&a),
            shape(&Url::parse("https://t.test/p?id=1").unwrap())
        );
        assert!(skipped(&Url::parse("https://t.test/x/logo.PNG").unwrap()));
        assert!(!skipped(
            &Url::parse("https://t.test/api/v1.2/users").unwrap()
        ));
        assert!(!skipped(&Url::parse("https://t.test/app.js").unwrap()));
    }

    #[test]
    fn avoid_default_matches_logout_and_delete() {
        let avoid = Regex::new(DEFAULT_AVOID).unwrap();
        for t in [
            "Log out",
            "logout",
            "Sign Out",
            "Delete item",
            "Remove",
            "Cancel order",
        ] {
            assert!(avoid.is_match(t), "{t}");
        }
        for t in ["Details", "Login", "Sign in", "Load more", "Deleted items"] {
            assert!(!avoid.is_match(t), "{t}");
        }
    }

    #[test]
    fn post_forms_extracts_defaults() {
        let base = Url::parse("https://t.test/app/").unwrap();
        let html = r#"<form action="/search"><input name="q"></form>
            <form method="POST" action="signup#x"><input type="email" name="mail"><input type="password" name="pw">
            <input name="plan" value="pro"><input type="submit" name="go" value="Go"><textarea name="bio"></textarea></form>"#;
        let forms = post_forms(&base, "text/html; charset=utf-8", html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].0.as_str(), "https://t.test/app/signup");
        assert_eq!(
            forms[0].1,
            "mail=kage%40example.com&pw=Kage-Test-1%21&plan=pro&bio=test"
        );
        assert!(post_forms(&base, "application/json", html).is_empty());
    }

    #[test]
    fn crawl_cursor_round_trips() {
        let c = CrawlCursor {
            queue: vec![("https://t.test/a".into(), 1)],
            seen: vec!["https://t.test:443/a?".into()],
            pages: 3,
            errors: 1,
            out_of_scope: 2,
            posts: vec![("https://t.test/p".into(), "a=1".into(), 2)],
            spa: Some(SpaFrontier {
                work: vec![
                    Work::Page {
                        url: "https://t.test/".into(),
                        depth: 0,
                    },
                    Work::Action {
                        state_url: "https://t.test/items".into(),
                        replay: vec![ActionRef {
                            sel: "#load".into(),
                            text: "Load".into(),
                            kind: "click".into(),
                            method: String::new(),
                        }],
                        action: ActionRef {
                            sel: "form:nth-of-type(1)".into(),
                            text: "Save".into(),
                            kind: "form".into(),
                            method: "post".into(),
                        },
                        depth: 2,
                    },
                ],
                states: vec!["0123456789abcdef".into()],
                queued: vec!["0123456789abcdef #load".into()],
            }),
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(serde_json::from_value::<CrawlCursor>(v).unwrap(), c);
        // Cursors saved before posts and spa existed still load.
        let old = json!({"queue": [["https://t.test/a", 1]], "seen": [], "pages": 1, "errors": 0, "out_of_scope": 0});
        let old: CrawlCursor = serde_json::from_value(old).unwrap();
        assert!(old.posts.is_empty() && old.spa.is_none());
    }

    #[tokio::test]
    async fn start_crawl_rejects_unknown_persona_upfront() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-persona");
        let v = json!({"url": "https://t.test/", "persona": "ghost"});
        let err =
            start_crawl(&td.cx, &Args::new("job.start", &v), None).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.message, "persona ghost");
        assert_eq!(jobs::list(&td.d.state, 10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn static_crawl_budget_stop_finishes_interrupted_and_keeps_frontier() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-budget");
        td.set_budget("0");
        let v = json!({"url": "https://t.test/start"});
        let started = start_crawl(&td.cx, &Args::new("job.start", &v), None).expect("start_crawl");
        let id = super::super::jobs::job_id(started["job"].as_str().unwrap()).unwrap();
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("interrupted"), "{finished}");
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(finished["result"]["pages"], json!(0), "{finished}");
        assert_eq!(finished["result"]["errors"], json!(0), "{finished}");
        assert!(
            finished["result"]["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(jobs::ranked(&td.d.state, id).unwrap().len(), 0);
        let cur: CrawlCursor =
            serde_json::from_value(jobs::cursor(&td.d.state, id).expect("cursor")).expect("parse");
        assert_eq!(
            cur.queue.first().map(|(u, _)| u.as_str()),
            Some("https://t.test/start"),
            "refused seed must be put back at the front of the queue"
        );
    }

    #[tokio::test]
    async fn expand_state_same_url_queues_new_links_and_skips_before_and_non_http() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-expand-state");
        let crawl = Crawl {
            cx: td.cx.clone(),
            job: 1,
            max_pages: 50,
            max_depth: 3,
            persona: None,
            profile: None,
            rps: None,
            hosts: HashSet::from(["t.test".to_owned()]),
            spa: true,
            submit_forms: false,
            avoid: Regex::new(DEFAULT_AVOID).unwrap(),
            max_actions: 10,
            budget_error: std::sync::Mutex::new(None),
        };
        let before_links = vec![
            Url::parse("https://t.test/old").unwrap(),
            Url::parse("https://other.test/old-oos").unwrap(),
        ];
        let after = crate::fns::crawl_browser::PageState {
            url: "https://t.test/app".to_owned(),
            key: "afterkey".to_owned(),
            links: vec![
                Url::parse("https://t.test/old").unwrap(),
                Url::parse("https://other.test/old-oos").unwrap(),
                Url::parse("https://t.test/revealed").unwrap(),
                Url::parse("https://other.test/new-oos").unwrap(),
                Url::parse("ftp://t.test/file").unwrap(),
                Url::parse("mailto:a@b.test").unwrap(),
            ],
            actions: Vec::new(),
        };
        let mut f = SpaFrontier::default();
        let mut seen = HashSet::new();
        let mut oos = 0;
        crawl.expand_state(
            &mut f,
            &mut seen,
            &mut oos,
            &after,
            "https://t.test/app",
            &[],
            0,
            true,
            &before_links,
        );
        assert_eq!(
            f.work,
            vec![Work::Page {
                url: "https://t.test/revealed".to_owned(),
                depth: 1
            }]
        );
        assert_eq!(oos, 1, "only new-oos counted; old-oos and non-http skipped");
    }

    #[test]
    fn dom_links_js_filters_http_and_https_only() {
        assert!(DOM_LINKS.contains("u.protocol === 'http:' || u.protocol === 'https:'"));
    }
}
