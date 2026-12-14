//! The state model of a single-page-app crawl: a page state is its path plus its visible
//! interactive elements; actions are clicks and form submissions. The scripts run in the
//! page; [`SpaFrontier`] decides what is explored next.

use std::collections::HashSet;
use std::fmt::Write as _;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use url::Url;

/// The browser-side link collector: links, form targets (GET forms with defaults) and
/// same-origin script sources of the live DOM, as an array of absolute `http`/`https` URLs
/// without fragments (read it with [`http_links`]).
pub const DOM_LINKS: &str = r#"(() => {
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

/// Reads the page state: links (like the static collector), visible enabled interactive
/// elements with unique selectors, and forms. Its result goes to [`page_state`].
pub const STATE_JS: &str = r#"(() => {
  const q = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const unique = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const volatile = /\d{3,}|[0-9a-f]{8,}/i;
  const sel = (el) => {
    const tag = el.tagName.toLowerCase();
    if (el.id && !volatile.test(el.id) && unique('#' + CSS.escape(el.id))) return '#' + CSS.escape(el.id);
    const name = el.getAttribute('name');
    if (name && unique(tag + '[name=' + q(name) + ']')) return tag + '[name=' + q(name) + ']';
    for (const a of ['data-testid', 'data-test', 'data-qa', 'aria-label']) {
      const v = el.getAttribute(a);
      if (v && unique('[' + a + '=' + q(v) + ']')) return '[' + a + '=' + q(v) + ']';
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 8) {
      if (cur === document.body) { parts.unshift('body'); break; }
      if (cur !== el && cur.id && !volatile.test(cur.id) && unique('#' + CSS.escape(cur.id))) { parts.unshift('#' + CSS.escape(cur.id)); break; }
      let n = 1, sib = cur;
      while ((sib = sib.previousElementSibling)) if (sib.tagName === cur.tagName) n++;
      parts.unshift(cur.tagName.toLowerCase() + ':nth-of-type(' + n + ')');
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled; };
  const text = (el) => (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 40);
  const links = new Set();
  for (const a of document.querySelectorAll('a[href], area[href], iframe[src], frame[src]')) {
    try { const u = new URL(a.href || a.src, location.href); if (u.protocol === 'http:' || u.protocol === 'https:') { u.hash = ''; links.add(u.href); } } catch (e) {}
  }
  const sig = [];
  const actions = [];
  const seen = new Set();
  for (const el of document.querySelectorAll('button, [role=button], a, input[type=submit], input[type=button], [onclick], summary')) {
    if (!visible(el) || el.closest('form') && (el.type === 'submit' || el.tagName === 'BUTTON' && (el.type || 'submit') === 'submit')) continue;
    const href = el.tagName === 'A' ? (el.getAttribute('href') || '') : '';
    sig.push([el.tagName.toLowerCase(), el.getAttribute('role') || '', text(el), href].join('|'));
    // Links that navigate are links; anchors without one (or to a fragment) act.
    if (el.tagName === 'A' && href && !href.startsWith('#') && !href.startsWith('javascript:')) continue;
    const s = sel(el);
    if (seen.has(s)) continue;
    seen.add(s);
    actions.push({sel: s, text: text(el), kind: 'click', method: ''});
  }
  for (const f of document.querySelectorAll('form')) {
    if (!visible(f)) continue;
    const submit = f.querySelector('[type=submit], button:not([type]), button[type=submit]');
    const method = (f.getAttribute('method') || 'get').toLowerCase();
    sig.push(['form', method, f.getAttribute('action') || '', Array.from(f.elements).map((e) => e.name).join(',')].join('|'));
    actions.push({sel: sel(f), text: submit ? text(submit) : (f.getAttribute('action') || 'form'), kind: 'form', method});
  }
  sig.sort();
  return {url: location.href, sig: location.pathname + '\n' + sig.join('\n'), links: Array.from(links), actions};
})()"#;

/// Fills a form's fields by type and submits it (a function of the form element).
pub const SUBMIT_JS: &str = r#"(f) => {
  for (const el of f.elements) {
    const t = (el.type || '').toLowerCase();
    if (!el.name || ['submit', 'button', 'image', 'reset', 'file', 'hidden'].includes(t) || el.disabled) continue;
    const set = (v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); if (d && d.set) d.set.call(el, v); else el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); el.dispatchEvent(new Event('change', {bubbles: true})); };
    if (t === 'checkbox' || t === 'radio') { if (!el.checked) el.click(); continue; }
    if (el.tagName === 'SELECT') { const o = Array.from(el.options).find((o) => o.value); if (o) set(o.value); continue; }
    if (el.value) continue;
    set({email: 'kage@example.com', password: 'Kage-Test-1!', number: '1', tel: '5555555555', url: 'https://example.com', date: '2024-01-01'}[t] || 'test');
  }
  const s = f.querySelector('[type=submit], button:not([type]), button[type=submit]');
  if (s) s.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit();
}"#;

/// One action of a page state: a click on `sel`, or filling and submitting form `sel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRef {
    pub sel: String,
    pub text: String,
    /// `click` or `form`.
    pub kind: String,
    /// A form's method (lowercase); empty for clicks.
    #[serde(default)]
    pub method: String,
}

/// What a page shows: the state key, its links and its actions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageState {
    pub url: String,
    /// 16 hex digits of SHA-256 over the path and the interactive elements: equal keys are
    /// the same state, whatever the URL's query or fragment.
    pub key: String,
    pub links: Vec<Url>,
    pub actions: Vec<ActionRef>,
}

/// SPA crawl work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Work {
    Page {
        url: String,
        depth: usize,
    },
    /// Loads `state_url`, replays `replay`, then takes `action`.
    Action {
        state_url: String,
        replay: Vec<ActionRef>,
        action: ActionRef,
        depth: usize,
    },
}

/// The SPA frontier, saved in the crawl cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaFrontier {
    pub work: Vec<Work>,
    /// State keys already expanded.
    pub states: Vec<String>,
    /// `state key + selector` of queued actions.
    #[serde(default)]
    pub queued: Vec<String>,
}

/// How far a SPA crawl goes.
#[derive(Debug, Clone)]
pub struct SpaLimits {
    /// Deepest work queued, and longest action path replayed.
    pub max_depth: usize,
    /// Actions queued per state.
    pub max_actions: usize,
    /// Submits forms whose method is not GET.
    pub submit_forms: bool,
    /// Actions whose text or selector matches are never taken (logout, delete).
    pub avoid: Regex,
}

/// The `http`/`https` URLs of a JSON array of URL strings (as [`DOM_LINKS`] returns), fragments
/// stripped; other schemes and unparsable entries are dropped.
pub fn http_links(v: &Value) -> Vec<Url> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().and_then(|s| Url::parse(s).ok()))
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .map(|mut u| {
            u.set_fragment(None);
            u
        })
        .collect()
}

/// The page state [`STATE_JS`] returned.
pub fn page_state(v: &Value) -> PageState {
    let sig = v["sig"].as_str().unwrap_or_default();
    let digest = Sha256::digest(sig.as_bytes());
    let mut key = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(key, "{b:02x}");
    }
    PageState {
        url: v["url"].as_str().unwrap_or_default().to_owned(),
        key,
        links: http_links(&v["links"]),
        actions: Vec::deserialize(&v["actions"]).unwrap_or_default(),
    }
}

/// The expression that takes `a` (a click, or a filled form's submission): `true` when taken,
/// `false` when its element is gone.
pub fn act_expr(a: &ActionRef) -> String {
    let sel = serde_json::to_string(&a.sel).unwrap_or_default();
    let body = if a.kind == "form" {
        format!("({SUBMIT_JS})(el)")
    } else {
        "el.scrollIntoView({block: 'center'}); el.click()".to_owned()
    };
    format!(
        "(() => {{ const el = document.querySelector({sel}); if (!el) return false; {body}; return true; }})()"
    )
}

impl SpaFrontier {
    /// Queues state `s`'s links (as pages, when `with_links`) and actions; `replay` leads to
    /// it from `state_url`. Links in `skip_links` (those the page showed before the action
    /// that led here) and non-`http(s)` links are ignored. `allowed` is the crawl's scope,
    /// `seen` the URL shapes already queued (`shape` makes one), `skipped` drops static files.
    /// Returns how many URLs were out of scope (1 for a state reached outside it, which is not
    /// acted on).
    #[allow(clippy::too_many_arguments)]
    pub fn expand(
        &mut self,
        s: &PageState,
        state_url: &str,
        replay: &[ActionRef],
        depth: usize,
        with_links: bool,
        skip_links: &[Url],
        lim: &SpaLimits,
        allowed: &dyn Fn(&Url) -> bool,
        seen: &mut HashSet<String>,
        shape: fn(&Url) -> String,
        skipped: fn(&Url) -> bool,
    ) -> usize {
        // A state the crawl landed in outside its scope (a redirect, an SSO hop) is not acted on.
        if !Url::parse(state_url).is_ok_and(|u| allowed(&u)) {
            return 1;
        }
        if depth >= lim.max_depth {
            return 0;
        }
        let mut out_of_scope = 0;
        if with_links {
            let skip: HashSet<&Url> = skip_links.iter().collect();
            for u in &s.links {
                if !matches!(u.scheme(), "http" | "https") || skipped(u) || skip.contains(u) {
                    continue;
                }
                if !allowed(u) {
                    out_of_scope += 1;
                    continue;
                }
                if seen.insert(shape(u)) {
                    self.work.push(Work::Page {
                        url: u.to_string(),
                        depth: depth + 1,
                    });
                }
            }
        }
        if replay.len() >= lim.max_depth {
            return out_of_scope;
        }
        let mut n = 0;
        for a in &s.actions {
            if n >= lim.max_actions {
                break;
            }
            if lim.avoid.is_match(&a.text) || lim.avoid.is_match(&a.sel) {
                continue;
            }
            if a.kind == "form" && a.method != "get" && !lim.submit_forms {
                continue;
            }
            let key = format!("{} {}", s.key, a.sel);
            if self.queued.contains(&key) {
                continue;
            }
            self.queued.push(key);
            n += 1;
            self.work.push(Work::Action {
                state_url: state_url.to_owned(),
                replay: replay.to_vec(),
                action: a.clone(),
                depth: depth + 1,
            });
        }
        out_of_scope
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn click(sel: &str, text: &str) -> ActionRef {
        ActionRef {
            sel: sel.into(),
            text: text.into(),
            kind: "click".into(),
            method: String::new(),
        }
    }

    fn form(sel: &str, method: &str) -> ActionRef {
        ActionRef {
            sel: sel.into(),
            text: "Save".into(),
            kind: "form".into(),
            method: method.into(),
        }
    }

    fn url_shape(u: &Url) -> String {
        format!("{}{}", u.host_str().unwrap_or_default(), u.path())
    }

    fn static_file(u: &Url) -> bool {
        u.path().ends_with(".png")
    }

    fn limits() -> SpaLimits {
        SpaLimits {
            max_depth: 3,
            max_actions: 2,
            submit_forms: false,
            avoid: Regex::new(r"(?i)log ?out|delete").unwrap(),
        }
    }

    #[test]
    fn the_frontier_round_trips() {
        let f = SpaFrontier {
            work: vec![
                Work::Page {
                    url: "https://t.test/".into(),
                    depth: 0,
                },
                Work::Action {
                    state_url: "https://t.test/items".into(),
                    replay: vec![click("#load", "Load")],
                    action: form("form:nth-of-type(1)", "post"),
                    depth: 2,
                },
            ],
            states: vec!["0123456789abcdef".into()],
            queued: vec!["0123456789abcdef #load".into()],
        };
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["work"][1]["kind"], "action");
        assert_eq!(serde_json::from_value::<SpaFrontier>(v).unwrap(), f);
        let old = json!({"work": [], "states": []});
        let old: SpaFrontier = serde_json::from_value(old).unwrap();
        assert!(
            old.queued.is_empty(),
            "frontiers saved before `queued` still load"
        );
    }

    #[test]
    fn page_states_key_on_the_signature() {
        let sig = "/items\nbutton||Load|";
        let v = json!({
            "url": "https://t.test/items?page=2",
            "sig": sig,
            "links": ["https://t.test/a#top", "not a url", 7, "javascript:alert(1)", "ftp://t.test/f"],
            "actions": [{"sel": "#load", "text": "Load", "kind": "click"}],
        });
        let s = page_state(&v);
        assert_eq!(s.url, "https://t.test/items?page=2");
        assert_eq!(s.key.len(), 16);
        assert!(s.key.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(s.links, [Url::parse("https://t.test/a").unwrap()]);
        assert_eq!(s.actions, [click("#load", "Load")]);
        let same = page_state(&json!({"url": "https://t.test/items", "sig": sig}));
        assert_eq!(same.key, s.key, "the same path and elements");
        assert_ne!(page_state(&json!({"sig": "/other"})).key, s.key);
        let empty = page_state(&json!(null));
        assert!(empty.url.is_empty() && empty.links.is_empty());
        assert!(empty.actions.is_empty());
    }

    #[test]
    fn act_expressions_click_or_submit() {
        let c = act_expr(&click("a[name=\"x\"]", "X"));
        assert!(
            c.contains(r#"document.querySelector("a[name=\"x\"]")"#),
            "{c}"
        );
        assert!(
            c.contains("el.click()") && !c.contains("requestSubmit"),
            "{c}"
        );
        let f = act_expr(&form("#f", "post"));
        assert!(
            f.contains(SUBMIT_JS) && f.ends_with("(el); return true; })()"),
            "{f}"
        );
    }

    #[test]
    fn expansion_queues_links_and_actions_within_limits() {
        let allowed = |u: &Url| u.host_str() == Some("t.test");
        let state = PageState {
            url: "https://t.test/items".into(),
            key: "k1".into(),
            links: [
                "https://t.test/a",
                "https://t.test/a?x=1",
                "https://t.test/i.png",
                "https://o.test/b",
            ]
            .iter()
            .map(|u| Url::parse(u).unwrap())
            .collect(),
            actions: vec![
                click("#logout", "Log out"),
                form("#search", "get"),
                form("#save", "post"),
                click("#more", "More"),
                click("#last", "Last"),
            ],
        };
        let (lim, mut seen) = (limits(), HashSet::new());
        let mut f = SpaFrontier::default();
        let oos = f.expand(
            &state,
            "https://t.test/items",
            &[],
            1,
            true,
            &[],
            &lim,
            &allowed,
            &mut seen,
            url_shape,
            static_file,
        );
        assert_eq!(oos, 1, "o.test is out of scope");
        assert_eq!(
            f.work,
            [
                Work::Page {
                    url: "https://t.test/a".into(),
                    depth: 2
                },
                Work::Action {
                    state_url: "https://t.test/items".into(),
                    replay: vec![],
                    action: form("#search", "get"),
                    depth: 2
                },
                Work::Action {
                    state_url: "https://t.test/items".into(),
                    replay: vec![],
                    action: click("#more", "More"),
                    depth: 2
                }
            ]
        );
        assert_eq!(f.queued, ["k1 #search", "k1 #more"]);
        // Expanding it again queues no link or action twice.
        let before = f.work.len();
        f.expand(
            &state,
            "https://t.test/items",
            &[],
            1,
            true,
            &[],
            &lim,
            &allowed,
            &mut seen,
            url_shape,
            static_file,
        );
        assert_eq!(f.work.len(), before + 1, "only the action past the cap");
        // A state outside the scope, at the depth limit, or behind the longest replay.
        let mut g = SpaFrontier::default();
        let at = |g: &mut SpaFrontier, url: &str, replay: &[ActionRef], depth: usize| {
            g.expand(
                &state,
                url,
                replay,
                depth,
                true,
                &[],
                &lim,
                &allowed,
                &mut HashSet::new(),
                url_shape,
                static_file,
            )
        };
        assert_eq!(at(&mut g, "https://o.test/", &[], 0), 1);
        assert_eq!(at(&mut g, "https://t.test/items", &[], 3), 0);
        assert!(g.work.is_empty());
        let long = vec![click("#a", "A"); 3];
        at(&mut g, "https://t.test/items", &long, 0);
        assert!(!g.work.is_empty());
        assert!(
            g.work.iter().all(|w| matches!(w, Work::Page { .. })),
            "{:?}",
            g.work
        );
    }

    #[test]
    fn expansion_skips_links_shown_before_the_action_and_non_http() {
        let allowed = |u: &Url| u.host_str() == Some("t.test");
        let u = |s: &str| Url::parse(s).unwrap();
        let before = vec![u("https://t.test/old"), u("https://other.test/old-oos")];
        let after = PageState {
            url: "https://t.test/app".into(),
            key: "afterkey".into(),
            links: vec![
                u("https://t.test/old"),
                u("https://other.test/old-oos"),
                u("https://t.test/revealed"),
                u("https://other.test/new-oos"),
                u("ftp://t.test/file"),
                u("mailto:a@b.test"),
            ],
            actions: Vec::new(),
        };
        let mut f = SpaFrontier::default();
        let oos = f.expand(
            &after,
            "https://t.test/app",
            &[],
            0,
            true,
            &before,
            &limits(),
            &allowed,
            &mut HashSet::new(),
            url_shape,
            static_file,
        );
        assert_eq!(
            f.work,
            [Work::Page {
                url: "https://t.test/revealed".into(),
                depth: 1
            }]
        );
        assert_eq!(oos, 1, "only new-oos counted; old-oos and non-http skipped");
    }

    #[test]
    fn http_links_keep_http_and_https_without_fragments() {
        let v = json!([
            "https://a.test/page#frag",
            "http://a.test/other",
            "ftp://a.test/file",
            "javascript:alert(1)",
            "mailto:x@y",
            "data:text/html,hi",
            "not a url"
        ]);
        let urls: Vec<String> = http_links(&v).iter().map(Url::to_string).collect();
        assert_eq!(urls, ["https://a.test/page", "http://a.test/other"]);
        for js in [DOM_LINKS, STATE_JS] {
            assert!(js.contains("u.protocol === 'http:' || u.protocol === 'https:'"));
        }
    }
}
