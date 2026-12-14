//! DOM XSS tracing: hooks on the DOM sinks, installed before any page script runs, record
//! what reaches them; a canary token marks the values that came from the test input.

use serde_json::{Value, json};

/// Sink hits a trace keeps.
pub const MAX_HITS: usize = 200;
/// Characters of a sink argument a hit keeps.
pub const MAX_HIT_ARG: usize = 300;

/// Hooks DOM sinks before any page script runs; `__KG_TOK__` is the canary (a JSON string,
/// see [`init_script`]). Hits go to `window["__kg_trace_" + TOK]`: `{sink, arg (≤ 300
/// chars), tainted}`, tainted ones first (up to 200 of each kind; a tainted argument is cut
/// around the canary, so a token deep in a long value is kept).
pub const TRACE_INIT_JS: &str = r#"(() => { const TOK = __KG_TOK__, KEY = '__kg_trace_' + TOK; if (window[KEY]) return;
 const th = [], uh = []; Object.defineProperty(window, KEY, {get() { return th.concat(uh); }});
 const rec = (sink, v) => { try { const a = String(v), idx = a.indexOf(TOK), t = idx >= 0, dst = t ? th : uh; if (dst.length < 200) { const start = t ? Math.max(0, idx - 120) : 0; dst.push({sink, arg: a.slice(start, start + 300), tainted: t}); } } catch (e) {} };
 const setter = (P, prop, sink) => { const d = Object.getOwnPropertyDescriptor(P, prop); if (d && d.set) Object.defineProperty(P, prop, {...d, set(v) { rec(sink, v); return d.set.call(this, v); }}); };
 setter(Element.prototype, 'innerHTML', 'innerHTML'); setter(ShadowRoot.prototype, 'innerHTML', 'innerHTML');
 setter(Element.prototype, 'outerHTML', 'outerHTML'); setter(HTMLIFrameElement.prototype, 'srcdoc', 'srcdoc');
 setter(HTMLScriptElement.prototype, 'src', 'script.src');
 const wrap = (o, n, sink, pick = (a) => a[0]) => { const f = o[n]; if (typeof f === 'function') o[n] = function (...a) { rec(sink, pick(a)); return f.apply(this, a); }; };
 wrap(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', (a) => a[1]);
 wrap(Document.prototype, 'write', 'document.write', (a) => a.join('')); wrap(Document.prototype, 'writeln', 'document.write', (a) => a.join(''));
 wrap(window, 'eval', 'eval'); wrap(window, 'open', 'window.open');
 for (const n of ['setTimeout', 'setInterval']) { const f = window[n]; window[n] = function (h, ...r) { if (typeof h === 'string') rec(n, h); return f.call(this, h, ...r); }; }
 window.Function = new Proxy(Function, {apply(t, s, a) { rec('Function', a.join(',')); return Reflect.apply(t, s, a); }, construct(t, a, nt) { rec('Function', a.join(',')); return Reflect.construct(t, a, nt); }});
 const jq = (j) => { if (j && j.fn && !j.fn.__kg) { j.fn.__kg = 1; const h = j.fn.html; j.fn.html = function (v) { if (arguments.length && typeof v === 'string') rec('jQuery.html', v); return h.apply(this, arguments); }; wrap(j, 'globalEval', 'jQuery.globalEval'); } return j; };
 for (const n of ['jQuery', '$']) { let cur; Object.defineProperty(window, n, {configurable: true, get() { return cur; }, set(v) { cur = jq(v); }}); }
})()"#;

/// Delivers canary messages (HTML and a redirect URL, as text, JSON and an object) from a
/// foreign origin; `__KG_TOK__` is the canary (a JSON string, see [`pm_script`]).
pub const TRACE_PM_JS: &str = r#"(() => { const T = __KG_TOK__, html = '<img src=x data-c=' + T + '>', url = 'https://kage-redirect.example/' + T;
 const o = {html, url, message: html, data: html, content: html, href: url, redirect: url, location: url};
 for (const data of [html, url, JSON.stringify(o), o]) { try { window.dispatchEvent(new MessageEvent('message', {data, origin: 'https://kage-attacker.example', source: null})); } catch (e) {} }
 return true; })()"#;

/// Whether `tok` can be a canary: 4-64 ASCII letters or digits (it is written into scripts).
#[must_use]
pub fn valid_token(tok: &str) -> bool {
    (4..=64).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// `tok` as a JS string literal.
fn tok_js(tok: &str) -> String {
    serde_json::to_string(tok).expect("a string serializes")
}

/// [`TRACE_INIT_JS`] for canary `tok`, to install before the page loads.
#[must_use]
pub fn init_script(tok: &str) -> String {
    TRACE_INIT_JS.replace("__KG_TOK__", &tok_js(tok))
}

/// [`TRACE_PM_JS`] for canary `tok`, to run once the page has loaded.
#[must_use]
pub fn pm_script(tok: &str) -> String {
    TRACE_PM_JS.replace("__KG_TOK__", &tok_js(tok))
}

/// The expression reading the recorded hits of canary `tok` as a JSON text (`[]` when the
/// hooks never ran); its parsed array goes to [`hits`].
#[must_use]
pub fn hits_script(tok: &str) -> String {
    let key = tok_js(&format!("__kg_trace_{tok}"));
    format!("JSON.stringify(window[{key}] || [])")
}

/// `s`, at most `n` characters.
fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The sink hits of a trace: the page's recorded hits `raw` (the first `2 * MAX_HITS`; the
/// page can reach them too, so only `{sink, arg}` is kept, cut and judged here) and a
/// `navigate` hit for each main-frame navigation after the first of `navs`. Tainted hits come
/// first (sinks, then navigations), then untainted navigations, then untainted sinks; at most
/// [`MAX_HITS`]. `tainted` is whether the argument holds `tok`.
#[must_use]
pub fn hits(raw: &[Value], navs: &[String], tok: &str) -> Vec<Value> {
    let mut tainted_hits = Vec::new();
    let mut untainted_navs = Vec::new();
    let mut untainted_js = Vec::new();
    for h in raw.iter().take(2 * MAX_HITS) {
        let (Some(sink), Some(arg)) = (h["sink"].as_str(), h["arg"].as_str()) else {
            continue;
        };
        let arg = clip(arg, MAX_HIT_ARG);
        let tainted = arg.contains(tok);
        let hit = json!({"sink": clip(sink, 32), "arg": arg, "tainted": tainted});
        if tainted {
            tainted_hits.push(hit);
        } else {
            untainted_js.push(hit);
        }
    }
    for u in navs.iter().skip(1) {
        let tainted = u.contains(tok);
        let hit = json!({"sink": "navigate", "arg": clip(u, MAX_HIT_ARG), "tainted": tainted});
        if tainted {
            tainted_hits.push(hit);
        } else {
            untainted_navs.push(hit);
        }
    }
    tainted_hits.extend(untainted_navs);
    tainted_hits.extend(untainted_js);
    tainted_hits.truncate(MAX_HITS);
    tainted_hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_token_must_be_alnum_4_to_64() {
        assert!(valid_token("kg12ab34"));
        assert!(valid_token(&"a".repeat(64)));
        for bad in ["abc", "kg-12", "kg'1", &"a".repeat(65)] {
            assert!(!valid_token(bad), "{bad}");
        }
    }

    #[test]
    fn scripts_carry_the_canary_as_a_string() {
        let init = init_script("kg12ab34");
        assert!(init.contains(r#"const TOK = "kg12ab34","#));
        assert!(!init.contains("__KG_TOK__"));
        let pm = pm_script("kg12ab34");
        assert!(pm.contains(r#"const T = "kg12ab34","#));
        assert!(!pm.contains("__KG_TOK__"));
        assert_eq!(
            hits_script("kg12ab34"),
            r#"JSON.stringify(window["__kg_trace_kg12ab34"] || [])"#
        );
    }

    #[test]
    fn hits_are_cut_judged_and_capped() {
        let raw = vec![
            json!({"sink": "innerHTML", "arg": "<b>kg12ab34</b>", "tainted": false}),
            json!({"sink": "eval", "arg": "x".repeat(400)}),
            json!({"sink": "s".repeat(40)}),
            json!({"arg": "no sink"}),
        ];
        let navs = vec![
            "https://t.test/".to_owned(),
            "https://evil.test/?kg12ab34".to_owned(),
        ];
        let h = hits(&raw, &navs, "kg12ab34");
        assert_eq!(h.len(), 3, "{h:?}");
        assert_eq!(
            h[0],
            json!({"sink": "innerHTML", "arg": "<b>kg12ab34</b>", "tainted": true})
        );
        assert_eq!(
            h[1],
            json!({"sink": "navigate", "arg": "https://evil.test/?kg12ab34", "tainted": true})
        );
        assert_eq!(h[2]["arg"].as_str().map(str::len), Some(MAX_HIT_ARG));
        assert_eq!(h[2]["tainted"], false);
        let many = vec![json!({"sink": "eval", "arg": "1"}); MAX_HITS + 5];
        assert_eq!(hits(&many, &navs, "kg12ab34").len(), MAX_HITS);
    }

    #[test]
    fn hits_put_tainted_first_then_navigations_across_double_cap() {
        let tok = "kgTok999";
        let mut raw: Vec<Value> = (0..MAX_HITS)
            .map(|i| json!({"sink": "innerHTML", "arg": format!("boot-{i}")}))
            .collect();
        // Tainted hits past MAX_HITS (within 2 * MAX_HITS) are still read and kept first.
        raw.push(json!({"sink": "innerHTML", "arg": format!("prefix <img src=x data={tok}>")}));
        raw.push(json!({"sink": "eval", "arg": format!("alert('{tok}')")}));
        // Initial load, an untainted navigation and a tainted one whose token sits past char 300.
        let navs = vec![
            "https://target.test/start".to_owned(),
            "https://target.test/other".to_owned(),
            format!("https://kage-redirect.example/{}/{tok}", "a".repeat(350)),
        ];
        let h = hits(&raw, &navs, tok);
        assert_eq!(h.len(), MAX_HITS);
        let at = |i: usize| (h[i]["sink"].as_str().unwrap(), h[i]["tainted"] == true);
        assert_eq!(at(0), ("innerHTML", true));
        assert_eq!(at(1), ("eval", true));
        assert_eq!(at(2), ("navigate", true));
        assert_eq!(at(3), ("navigate", false));
        assert_eq!(h[3]["arg"], "https://target.test/other");
        assert_eq!(at(4), ("innerHTML", false));
    }

    #[test]
    fn init_script_keeps_tainted_hits_apart_and_cuts_around_the_canary() {
        assert!(TRACE_INIT_JS.contains("const th = [], uh = []"));
        assert!(TRACE_INIT_JS.contains("th.concat(uh)"));
        assert!(TRACE_INIT_JS.contains("Math.max(0, idx - 120)"));
    }
}
