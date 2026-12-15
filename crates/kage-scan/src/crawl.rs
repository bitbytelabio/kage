//! The pure parts of a breadth-first spider: the links, form targets and script-referenced
//! paths of a response (robots.txt and sitemaps too), the POST forms of a page with default
//! values, the dedup key of a URL and the first queue of a crawl.

use std::collections::{HashSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use url::Url;

/// Element texts never clicked by default (logouts and destructive actions).
pub const DEFAULT_AVOID: &str =
    r"(?i)\b(log ?out|sign ?out|delete|remove|destroy|unsubscribe|deactivate|cancel)\b";

/// Response bytes parsed for links.
pub const MAX_PARSE: usize = 2 << 20;

/// Extensions fetched by nobody: their content has no links. SVG is XML that links (`href`,
/// `xlink:href`, `<script>`), so it is fetched.
pub const SKIP_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "css", "woff", "woff2", "ttf", "otf", "eot",
    "mp4", "webm", "mp3", "wav", "avi", "mov", "zip", "gz", "tar", "7z", "rar", "exe", "dmg",
    "iso", "pdf",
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
    Regex::new(
        r#"(?i)\b(name|value|method|action|type|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#,
    )
    .expect("named regex")
});
static BASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<base\b([^>]*)>").expect("base regex"));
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

/// The document base of an HTML page: the first `<base href>` resolved against `page`, when it
/// is http(s); else `page`.
fn document_base(page: &Url, body: &str) -> Url {
    BASE.captures(body)
        .and_then(|c| {
            attr_map(&c[1])
                .into_iter()
                .find_map(|(k, v)| (k == "href").then_some(v))
        })
        .and_then(|href| page.join(href.trim()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .unwrap_or_else(|| page.clone())
}

/// The absolute http(s) URLs a response links to (fragments dropped): robots.txt `Allow`,
/// `Disallow` and `Sitemap` lines, sitemap `<loc>`s, path literals of scripts and JSON, and
/// for HTML (and SVG) the link attributes plus each GET form's target with its named fields at
/// their default values, resolved against the page's `<base href>`. Pass at most
/// [`MAX_PARSE`] bytes of `body`.
pub fn links(base: &Url, content_type: &str, body: &str) -> Vec<Url> {
    let mut out = Vec::new();
    let mut push = |base: &Url, raw: &str| {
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
                    push(base, v.trim().trim_end_matches('*').trim_end_matches('$'));
                }
            }
        }
        return out;
    }
    if path.ends_with(".xml") || ct.contains("xml") && body.contains("<loc>") {
        for c in LOC.captures_iter(body) {
            push(base, &c[1]);
        }
        return out;
    }
    if ct.contains("javascript") || ct.contains("json") || path.ends_with(".js") {
        for c in JS_PATH.captures_iter(body) {
            let p = &c[1];
            // Paths that look like files or routes, not "/" alone or regex fragments.
            if p.len() > 1 && !p.contains("//") || p.starts_with("http") {
                push(base, p);
            }
        }
        return out;
    }
    // Only markup has a `<base>`: a script string holding one never moves its paths.
    let doc = document_base(base, body);
    for c in ATTR.captures_iter(body) {
        push(
            &doc,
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
        let Ok(mut u) = doc.join(&get("action").unwrap_or_default()) else {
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
pub fn post_forms(base: &Url, content_type: &str, body: &str) -> Vec<(Url, String)> {
    if !content_type.to_ascii_lowercase().contains("html") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let doc = document_base(base, body);
    for f in FORM.captures_iter(body) {
        let attrs = attr_map(&f[1]);
        let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        if !get("method").is_some_and(|m| m.eq_ignore_ascii_case("post")) {
            continue;
        }
        let Ok(mut u) = doc.join(&get("action").unwrap_or_default()) else {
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
pub fn url_shape(u: &Url) -> String {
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

/// Whether `u`'s path ends in an extension of [`SKIP_EXT`] (any case).
pub fn skipped_ext(u: &Url) -> bool {
    u.path()
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.len() <= 5 && SKIP_EXT.contains(&ext.to_ascii_lowercase().as_str()))
        && u.path().contains('.')
}

/// The first queue of a crawl, as `(url, depth)`: every seed, then (`meta`) each new origin's
/// robots.txt and sitemap.xml, so those never use up a page budget before the seeds. `seen`
/// gains the [`url_shape`] of each queued URL.
pub fn initial_queue(
    seeds: &[Url],
    meta: bool,
    seen: &mut HashSet<String>,
) -> VecDeque<(Url, usize)> {
    let mut queue = VecDeque::new();
    for s in seeds {
        if seen.insert(url_shape(s)) {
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
                    if seen.insert(url_shape(&u)) {
                        queue.push_back((u, 0));
                    }
                }
            }
        }
    }
    queue
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(url_shape(&a), url_shape(&b));
        assert_ne!(
            url_shape(&a),
            url_shape(&Url::parse("https://t.test/p?id=1").unwrap())
        );
        assert!(skipped_ext(
            &Url::parse("https://t.test/x/logo.PNG").unwrap()
        ));
        assert!(!skipped_ext(
            &Url::parse("https://t.test/api/v1.2/users").unwrap()
        ));
        assert!(!skipped_ext(&Url::parse("https://t.test/app.js").unwrap()));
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
    fn base_href_moves_relative_links_and_forms() {
        let page = Url::parse("https://t.test/app/page").unwrap();
        let html = r#"<base href="/portal/"><a href="users">u</a><form action="search"><input name="q"></form>"#;
        assert_eq!(
            strs(links(&page, "text/html", html)),
            [
                "https://t.test/portal/",
                "https://t.test/portal/users",
                "https://t.test/portal/search",
                "https://t.test/portal/search?q=test"
            ]
        );
        let js_base = r#"<base href="javascript:alert(1)"><a href="x">"#;
        assert_eq!(
            strs(links(&page, "text/html", js_base)),
            ["https://t.test/app/x"]
        );
        let post = r#"<base href="/portal/"><form method=post action="signup"></form>"#;
        let forms = post_forms(&page, "text/html", post);
        assert_eq!(forms[0].0.as_str(), "https://t.test/portal/signup");
    }

    #[test]
    fn svg_is_crawled_for_links() {
        let svg = Url::parse("https://t.test/i/logo.svg").unwrap();
        assert!(!skipped_ext(&svg));
        let body = r#"<svg><a xlink:href="/x"/><script href="/s.js"/></svg>"#;
        assert_eq!(
            strs(links(&svg, "image/svg+xml", body)),
            ["https://t.test/x", "https://t.test/s.js"]
        );
    }
}
