// Stored cross-site scripting (CWE-79): a value stored by this request comes back unencoded
// on another page of the same origin; a value shown but encoded is an informational finding.

fn remediation() {
    "Encode stored data for its output context on every page that shows it; add a restrictive Content-Security-Policy."
}

// The exchange (a GET shows its own input) plus recorded HTML pages of the same origin.
fn sinks(ex, max) {
    let res = [];
    let seen = [];
    if ex.m == "GET" {
        res.push(#{url: ex.url, id: ex.id});
        seen.push(ex.url);
    }
    let origin = kg_origin(ex);
    for r in history.ls(#{host: ex.host, method: "GET", status: "2xx", exclude_probes: true, scope: "all", limit: 200}).items {
        let u = r.url ?? "";
        let ct = (r.ct ?? "").to_lower();
        if u == "" || !u.starts_with(origin) || !ct.contains("html") || seen.contains(u) {
            continue;
        }
        seen.push(u);
        res.push(#{url: u, id: r.id});
        if res.len() >= max {
            break;
        }
    }
    res
}

fn primed(hits, id) {
    for h in hits {
        if h.p.id == id {
            return true;
        }
    }
    false
}

fn check(ex) {
    let found = [];
    if ex.m == "GET" && kg_strength() == "low" {
        return found;
    }
    let pages = sinks(ex, kg_scale(8));
    if pages.len() == 0 {
        return found;
    }
    // Prime every value with a token of its own.
    let marks = [];
    for p in kg_points(ex, 20) {
        if p.kind == "path" {
            continue;
        }
        let t = kg_token();
        scan.probe(ex.id, p.id, p.value + t);
        marks.push(#{p: p, t: t});
    }
    // The pages that show the token store the value.
    let hits = [];
    for page in pages {
        let r = scan.probe(page.id);
        for m in marks {
            if !primed(hits, m.p.id) && r.body.contains(m.t) {
                hits.push(#{p: m.p, t: m.t, page: page});
            }
        }
    }
    for h in hits {
        let p = h.p;
        let tag = "<" + h.t + "x>";
        scan.probe(ex.id, p.id, p.value + tag);
        let r = scan.probe(h.page.id);
        if kg_html(r) && r.body.contains(tag) {
            found.push(kg_issue("xss-stored", "Stored cross-site scripting", "high", "firm", p, r,
                kg_around(r.body, tag),
                "A value stored through this request comes back unencoded on " + h.page.url + ", so markup in it runs in every visitor's browser.",
                "79", remediation()));
            continue;
        }
        let q = h.t + "\"'" + h.t;
        scan.probe(ex.id, p.id, p.value + q);
        let r2 = scan.probe(h.page.id);
        if kg_html(r2) && r2.body.contains(q) {
            found.push(kg_issue("xss-stored", "Stored unencoded quotes (possible stored XSS)", "medium", "tentative", p, r2,
                kg_around(r2.body, q),
                "Quotes in a stored value come back unencoded on " + h.page.url + "; inside an attribute they allow injecting event handlers.",
                "79", remediation()));
            continue;
        }
        found.push(kg_issue("input-stored", "Input stored and shown in another page", "info", "certain", p, r2,
            "shown at " + h.page.url,
            "The value is stored by the server and shown on " + h.page.url + " (encoded: no script runs with the payloads tried).",
            "79", "Keep encoding stored data for its output context, and keep it out of views that do not need it."));
    }
    found
}
