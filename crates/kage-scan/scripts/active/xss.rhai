// Reflected cross-site scripting (CWE-79): an HTML tag reflected unencoded, a breakout from a
// script block, a javascript: URL in a link attribute, or unencoded quotes. At medium and high
// strength, vectors from PortSwigger's XSS cheat sheet also try filter bypasses: allowed tags
// with event handlers, JavaScript string and attribute breakouts, javascript: URL variants and
// (high only) polyglots.

// A cheat-sheet event-handler vector for a tag the filter lets through: tags in order of how
// many vectors they have (15 at medium, all at high), up to 3 vectors per passing tag.
fn tag_bypass(ex, p, t) {
    if kg_strength() == "low" {
        return ();
    }
    let tags = scan.xss_cheatsheet("events", #{browser: "chrome", interaction: false, hash: false, max: 1}).tags;
    if kg_strength() == "medium" && tags.len() > 15 {
        tags.truncate(15);
    }
    for tg in tags {
        let open = "<" + tg + " " + t;
        let r = scan.probe(ex.id, p.id, p.value + open + ">");
        if !r.body.contains(open) {
            continue;
        }
        let hit = kg_xss_reflects(ex, p, p.value, scan.xss_cheatsheet("events", #{browser: "chrome", interaction: false, hash: false, tag: tg, max: 3}).items);
        if hit != () {
            return hit;
        }
    }
    ()
}

fn check(ex) {
    let found = [];
    let remediation = "Encode output for its context (HTML body, attribute, JavaScript, URL) with a templating engine that escapes by default; add a restrictive Content-Security-Policy.";
    for p in kg_points(ex, 40) {
        let t = kg_token();
        let tag = "<" + t + "x>";
        let r = scan.probe(ex.id, p.id, p.value + tag);
        if !kg_html(r) {
            continue;
        }
        if r.body.contains(tag) {
            found.push(kg_issue("xss-reflected", "Reflected cross-site scripting", "high", "firm", p, r,
                kg_around(r.body, tag),
                "Markup sent in the value comes back unencoded in an HTML response, so a script can run in the victim's browser.",
                "79", remediation));
            continue;
        }
        // A filter that rejected the tag may still pass quotes: the quote probe runs either way.
        let reflected = r.body.contains(t);
        let in_script = reflected && regex_is_match("(?is)<script[^>]*>[^<]*" + t, r.body);

        // A filter drops or refuses arbitrary tags (rather than encoding them): try the tags it
        // may let through. A reflection that lost the tag's `x>` encoded it some other way
        // (%3C, &#60;), which no tag passes.
        if !in_script && !r.body.contains("&lt;" + t) && (!reflected || r.body.contains(t + "x>")) {
            let shows = reflected || scan.probe(ex.id, p.id, p.value + t).body.contains(t);
            if shows {
                let hit = tag_bypass(ex, p, t);
                if hit != () {
                    found.push(kg_issue("xss-reflected", "Reflected cross-site scripting (filter bypass)", "high", "firm", p, hit.r,
                        "vector " + hit.item.description + " → " + kg_around(hit.r.body, hit.item.code),
                        "A filter drops or refuses arbitrary tags, but a tag and event handler from the PortSwigger XSS cheat sheet come back unencoded in an HTML response, so a script runs without user interaction.",
                        "79", remediation));
                    continue;
                }
            }
        }

        if in_script {
            let close = "</script><" + t + "y>";
            let r2 = scan.probe(ex.id, p.id, p.value + t + close);
            if r2.body.contains(close) {
                found.push(kg_issue("xss-script", "Reflected cross-site scripting (script block breakout)", "high", "firm", p, r2,
                    kg_around(r2.body, close),
                    "The value is reflected inside a script block and a closing </script> tag sent in it comes back unencoded, so it breaks out of the script block and injects markup.",
                    "79", remediation));
                continue;
            }
            let q = regex_find("['\"`][^'\"`\\n]*" + t, r.body);
            if q != () && q.starts_with("'") {
                let hit = kg_xss_reflects_in(ex, p, p.value,
                    kg_xss("restricted-characters", #{context: "js_string_single", hash: false}, 8)
                        + kg_xss("waf-bypass-global-obj", #{context: "js_string_single"}, 4),
                    "(?is)<script[^>]*>[^<]*'[^'\\n]*");
                if hit != () {
                    found.push(kg_issue("xss-script", "Reflected cross-site scripting (JavaScript string breakout)", "high", "firm", p, hit.r,
                        "vector " + hit.item.description + " → " + kg_around(hit.r.body, hit.item.code),
                        "The value is reflected inside a single-quoted JavaScript string and a cheat-sheet breakout comes back unencoded, so it ends the string and runs code.",
                        "79", remediation));
                    continue;
                }
            }
        }

        let url_attr = "(?i)(?:href|src|action|formaction|data)\\s*=\\s*[\"']?\\s*";
        if reflected && regex_is_match(url_attr + "[^\"'<>\\s]*" + t, r.body) {
            let r3 = scan.probe(ex.id, p.id, "javascript:" + t + "//");
            if regex_is_match(url_attr + "javascript:" + t, r3.body) {
                found.push(kg_issue("xss-url", "Reflected cross-site scripting (javascript: URL)", "high", "firm", p, r3,
                    kg_around(r3.body, "javascript:" + t),
                    "The value becomes the start of a link or resource URL, and a javascript: URL sent in it is kept, so a click runs script.",
                    "79", remediation));
                continue;
            }
            let bypass = ();
            for it in kg_xss("restricted-characters", #{context: "attribute_href"}, 8) {
                // Probes encode `%`, so `%09javascript:` comes back as a relative URL.
                if it.code.contains("%") {
                    continue;
                }
                // The variant must start the attribute value, not sit in a query string.
                let rh = scan.probe(ex.id, p.id, it.code);
                let i = rh.body.index_of(it.code);
                if kg_html(rh) && i >= 0 && regex_is_match(url_attr + "$", rh.body.sub_string(0, i)) {
                    bypass = #{r: rh, item: it};
                    break;
                }
            }
            if bypass != () {
                found.push(kg_issue("xss-url", "Reflected cross-site scripting (javascript: URL filter bypass)", "high", "firm", p, bypass.r,
                    "vector " + bypass.item.description + " → " + kg_around(bypass.r.body, bypass.item.code),
                    "The value becomes a link or resource URL and a cheat-sheet javascript: variant passes the filter unencoded, so a click runs script.",
                    "79", remediation));
                continue;
            }
        }

        if reflected && !in_script {
            // Each context's regex matches the markup before the value.
            let contexts = [
                ["event_handler_js_string_single", "(?i)<[a-z][^<>]*\\son[a-z]+\\s*=\\s*\"[^\"]*'[^'\"]*"],
                ["attribute_double", "(?i)<[a-z][^<>]*=\\s*\"[^\"<>]*"],
                ["attribute_unquoted", "(?i)<[a-z][^<>]*=[^\\s\"'<>`=]*"],
            ];
            let ctx = ();
            for c in contexts {
                if regex_is_match(c[1] + t, r.body) {
                    ctx = c;
                    break;
                }
            }
            if ctx != () {
                let hit = kg_xss_reflects_in(ex, p, p.value, kg_xss("restricted-characters", #{context: ctx[0]}, 6), ctx[1]);
                if hit != () {
                    found.push(kg_issue("xss-attribute", "Reflected cross-site scripting (attribute breakout)", "high", "firm", p, hit.r,
                        "vector " + hit.item.description + " → " + kg_around(hit.r.body, hit.item.code),
                        "The value is reflected inside an HTML attribute and a cheat-sheet breakout for that context comes back unencoded, so it adds an event handler.",
                        "79", remediation));
                    continue;
                }
            }
        }

        if reflected && kg_strength() == "high" {
            let hit = kg_xss_reflects(ex, p, p.value, scan.xss_cheatsheet("polyglot", #{}).items);
            if hit != () {
                found.push(kg_issue("xss-reflected", "Reflected cross-site scripting (polyglot)", "high", "firm", p, hit.r,
                    "vector " + hit.item.description + " → " + kg_around(hit.r.body, hit.item.code),
                    "A polyglot vector from the PortSwigger XSS cheat sheet comes back unencoded; it executes in most HTML, attribute and script contexts.",
                    "79", remediation));
                continue;
            }
        }

        let q = t + "\"'" + t;
        let r4 = scan.probe(ex.id, p.id, p.value + q);
        if r4.body.contains(q) {
            if in_script {
                found.push(kg_issue("xss-script", "Unencoded quotes reflected in a script block (possible XSS)", "medium", "tentative", p, r4,
                    kg_around(r4.body, q),
                    "Quotes sent in the value come back unencoded inside a script block, where they can end a string literal and inject code.",
                    "79", remediation));
            } else {
                found.push(kg_issue("xss-attribute", "Unencoded quotes reflected (possible attribute XSS)", "medium", "tentative", p, r4,
                    kg_around(r4.body, q),
                    "Quotes sent in the value come back unencoded; inside an attribute they allow injecting event handlers.",
                    "79", remediation));
            }
        }
    }
    found
}
