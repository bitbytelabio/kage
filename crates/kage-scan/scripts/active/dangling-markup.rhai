// Dangling markup injection (CWE-116): an unterminated URL attribute from the PortSwigger XSS
// cheat sheet is reflected unencoded where plain script injection is filtered or blocked by CSP,
// so the rest of the page (CSRF tokens, personal data) leaks to another host.

fn check(ex) {
    let found = [];
    let host = "kage-dangle.example";
    let lines = [];
    for it in scan.xss_cheatsheet("dangling-markup", #{}).items {
        for l in it.code.split("\n") {
            if l.contains("//evil") {
                let c = l;
                c.replace("//evil", "//" + host);
                lines.push(#{description: it.description, code: c});
            }
        }
    }
    lines = kg_take(lines);
    for p in kg_points(ex, 30) {
        let t = kg_token();
        let tag = "<" + t + "x>";
        let g = scan.probe(ex.id, p.id, p.value + tag);
        if !kg_html(g) || g.body.contains("&lt;" + t) {
            continue;
        }
        // A value that never comes back cannot leak the page.
        if !g.body.contains(t) && !scan.probe(ex.id, p.id, p.value + t).body.contains(t) {
            continue;
        }
        // Plain tag injection without a CSP is the xss check's finding.
        if g.body.contains(tag) && kg_header(g, "content-security-policy") == "" {
            continue;
        }
        let hit = kg_xss_reflects(ex, p, p.value + "\">", lines);
        if hit != () {
            found.push(kg_issue("dangling-markup", "Dangling markup injection", "medium", "firm", p, hit.r,
                "vector " + hit.item.description + " → " + kg_around(hit.r.body, hit.item.code),
                "Markup with an unterminated URL attribute sent in the value comes back unencoded, so the browser sends the page content that follows it to another host, even where scripts cannot run.",
                "116", "Encode output for its HTML context; restrict img-src, form-action and default-src in a Content-Security-Policy so leaked markup cannot reach other hosts."));
        }
    }
    found
}
