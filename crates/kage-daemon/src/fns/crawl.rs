//! `job start crawl`: a breadth-first spider over the scope. Static mode fetches each page as
//! the session (recorded with origin `spider`, so it feeds the site map and the passive
//! scanner) and follows links, form targets, script-referenced paths, robots.txt and
//! sitemap.xml; browser mode loads each page in a kage browser profile (its XHR/fetch traffic
//! is recorded through the proxy) and reads links and forms from the live DOM.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use kage_proxy::ReplayMode;
use kage_script::{Args, CallError};
use regex::Regex;
use serde_json::{Value, json};
use url::Url;

use super::http::{Draft, SendOpts, send_draft};
use super::jobs::finish;
use crate::daemon::Cx;
use crate::jobs::{self, Row};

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
  for (const a of document.querySelectorAll('a[href], area[href], link[href], iframe[src], frame[src], script[src]')) {
    try { out.add(new URL(a.href || a.src, location.href).href); } catch (e) {}
  }
  for (const f of document.querySelectorAll('form')) {
    try {
      const u = new URL(f.getAttribute('action') || location.href, location.href);
      if ((f.method || 'get').toLowerCase() === 'get') {
        for (const el of f.elements) {
          if (el.name && !['submit','button','image','reset','file'].includes(el.type)) u.searchParams.set(el.name, el.value || 'test');
        }
      }
      out.add(u.href);
    } catch (e) {}
  }
  for (const el of document.querySelectorAll('[onclick], [data-href], [data-url]')) {
    const v = el.getAttribute('data-href') || el.getAttribute('data-url');
    if (v) { try { out.add(new URL(v, location.href).href); } catch (e) {} }
  }
  return Array.from(out);
})()"#;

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
}

impl Crawl {
    fn allowed(&self, u: &Url) -> bool {
        let rules = self.cx.d.scope.rules();
        if rules.has_includes() {
            return rules.url_in(u.as_str());
        }
        u.host_str()
            .is_some_and(|h| self.hosts.contains(&h.to_ascii_lowercase()))
    }

    /// Fetches `u` statically; returns its row and the links in it.
    async fn fetch(&self, u: &Url, depth: usize) -> (Row, Vec<Url>) {
        let draft = Draft {
            method: "GET".to_owned(),
            url: u.to_string(),
            ..Draft::default()
        };
        let opts = SendOpts {
            persona: self.persona.clone(),
            mode: ReplayMode::Proxy,
            http: None,
            hooks: false,
            origin: kage_proxy::origin::SPIDER.to_owned(),
            timeout: Duration::from_secs(30),
            rps: self.rps,
        };
        let mut row = Row {
            words: u.to_string(),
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
                    && let Ok(next) = u.join(&loc.value)
                {
                    found.push(next);
                }
                let body = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_PARSE)]);
                found.extend(links(u, &ct, &body));
                row.status = i64::from(r.status);
                row.length = i64::try_from(r.body.len()).unwrap_or(i64::MAX);
                row.wc = i64::try_from(body.split_whitespace().count()).unwrap_or(0);
                row.lc = i64::try_from(body.lines().count()).unwrap_or(0);
                row.ttfb_us = r.duration_ms.saturating_mul(1000);
                row.exchange = r.exchange_id.clone();
                row.extra = json!({"links": found.len(), "via": "static", "ct": ct}).to_string();
                (row, found)
            }
            Err(e) => {
                row.error = e.message;
                (row, Vec::new())
            }
        }
    }

    /// Loads `u` in the browser profile and reads the DOM's links.
    async fn browse(&self, profile: &str, u: &Url, depth: usize) -> (Row, Vec<Url>) {
        let mut row = Row {
            words: u.to_string(),
            label: depth.to_string(),
            ..Row::default()
        };
        // The browser dials through the capture proxy, which never blocks: check here.
        if let Err(e) = crate::egress::check(&self.cx, u.as_str())
            .await
            .and_then(|()| super::http::spend(&self.cx, 1))
        {
            row.error = e.message;
            return (row, Vec::new());
        }
        let reg = self.cx.d.registry();
        let opened = match reg
            .call(
                self.cx.clone(),
                "browser.open",
                json!({"name": profile, "url": u.as_str()}),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => {
                row.error = e.message;
                return (row, Vec::new());
            }
        };
        let found: Vec<Url> = match reg
            .call(
                self.cx.clone(),
                "browser.eval",
                json!({"name": profile, "js": DOM_LINKS}),
            )
            .await
        {
            Ok(v) => v
                .get("value")
                .unwrap_or(&v)
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().and_then(|s| Url::parse(s).ok()))
                .map(|mut u| {
                    u.set_fragment(None);
                    u
                })
                .collect(),
            Err(e) => {
                row.error = e.message;
                Vec::new()
            }
        };
        row.status = 200;
        row.extra =
            json!({"links": found.len(), "via": "browser", "final": opened.get("url")}).to_string();
        (row, found)
    }

    async fn run(self, seeds: Vec<Url>, cancel: kage_proxy::CancellationToken) -> Value {
        let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut enqueue = |queue: &mut VecDeque<(Url, usize)>, u: Url, depth: usize| {
            if seen.insert(shape(&u)) {
                queue.push_back((u, depth));
            }
        };
        let mut origins = HashSet::new();
        for s in seeds {
            if origins.insert(s.origin().ascii_serialization())
                && let (Ok(robots), Ok(sitemap)) = (s.join("/robots.txt"), s.join("/sitemap.xml"))
                && self.profile.is_none()
            {
                enqueue(&mut queue, robots, 0);
                enqueue(&mut queue, sitemap, 0);
            }
            enqueue(&mut queue, s, 0);
        }
        let (mut pages, mut errors, mut out_of_scope) = (0usize, 0usize, 0usize);
        while let Some((u, depth)) = queue.pop_front() {
            if cancel.is_cancelled() || pages >= self.max_pages {
                break;
            }
            pages += 1;
            let (row, found) = match &self.profile {
                Some(p) => self.browse(p, &u, depth).await,
                None => self.fetch(&u, depth).await,
            };
            errors += usize::from(!row.error.is_empty());
            let budget_out = row.error.contains("budget");
            let d = Arc::clone(&self.cx.d);
            let job = self.job;
            let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d.state, job, &row)).await;
            if budget_out {
                break;
            }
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
                enqueue(&mut queue, f, depth + 1);
            }
        }
        json!({"pages": pages, "errors": errors, "queued": queue.len(), "shapes": seen.len(), "out_of_scope_links": out_of_scope})
    }
}

pub(super) fn start_crawl(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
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
    let crawl = Crawl {
        cx: cx.clone(),
        job: 0,
        max_pages,
        max_depth: usize::try_from(a.i64_or("max_depth", 5)?.clamp(0, 100)).unwrap_or(5),
        persona: a.str("persona"),
        profile: a.str("browser"),
        rps: a.get("rps").and_then(Value::as_f64),
        hosts: seeds
            .iter()
            .filter_map(|u| u.host_str().map(str::to_ascii_lowercase))
            .collect(),
    };
    let spec = json!({"seeds": seeds.iter().map(Url::as_str).collect::<Vec<_>>(), "max_pages": max_pages, "browser": crawl.profile});
    let (id, live) = cx.d.jobs.create(
        &cx.d.state,
        "crawl",
        &cx.s.id,
        &a.str_or("label", ""),
        i64::try_from(max_pages).unwrap_or(0),
        &spec,
    )?;
    let crawl = Crawl { job: id, ..crawl };
    let d = Arc::clone(&cx.d);
    let session = cx.s.id.clone();
    tokio::spawn(async move {
        let cancel = live.cancel.clone();
        let result = crawl.run(seeds, cancel.clone()).await;
        let state = if cancel.is_cancelled() {
            "cancelled"
        } else {
            "done"
        };
        finish(&d, id, &session, state, "", result);
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": max_pages}))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
