// Reflected cross-site scripting (CWE-79): an HTML tag, then quotes, reflected unencoded.

fn check(ex) {
    let found = [];
    let remediation = "Encode output for its context (HTML body, attribute, JavaScript, URL) with a templating engine that escapes by default; add a restrictive Content-Security-Policy.";
    for p in kg_points(ex, 40) {
        let t = kg_token();
        let tag = "<" + t + "x>";
        let r = scan.probe(ex.id, p.id, p.value + tag);
        if !kg_header(r, "content-type").to_lower().contains("html") {
            continue;
        }
        if r.body.contains(tag) {
            found.push(kg_issue("xss-reflected", "Reflected cross-site scripting", "high", "firm", p, r,
                kg_around(r.body, tag),
                "Markup sent in the value comes back unencoded in an HTML response, so a script can run in the victim's browser.",
                "79", remediation));
            continue;
        }
        let q = t + "\"'" + t;
        let r2 = scan.probe(ex.id, p.id, p.value + q);
        if r2.body.contains(q) {
            found.push(kg_issue("xss-attribute", "Unencoded quotes reflected (possible attribute XSS)", "medium", "tentative", p, r2,
                kg_around(r2.body, q),
                "Quotes sent in the value come back unencoded; inside an attribute they allow injecting event handlers.",
                "79", remediation));
        }
    }
    found
}
