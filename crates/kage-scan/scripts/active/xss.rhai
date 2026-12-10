// Reflected cross-site scripting (CWE-79): an HTML tag reflected unencoded, a breakout from a
// script block, a javascript: URL in a link attribute, or unencoded quotes.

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
        }
        let url_attr = "(?i)(?:href|src|action|formaction|data)\\s*=\\s*[\"']?\\s*";
        if reflected && regex_is_match(url_attr + t, r.body) {
            let r3 = scan.probe(ex.id, p.id, "javascript:" + t + "//");
            if regex_is_match(url_attr + "javascript:" + t, r3.body) {
                found.push(kg_issue("xss-url", "Reflected cross-site scripting (javascript: URL)", "high", "firm", p, r3,
                    kg_around(r3.body, "javascript:" + t),
                    "The value becomes the start of a link or resource URL, and a javascript: URL sent in it is kept, so a click runs script.",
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
