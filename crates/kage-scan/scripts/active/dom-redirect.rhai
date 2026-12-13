// DOM-based open redirect (CWE-601): a query parameter or the fragment chooses where the page
// navigates in the browser (location, window.open). Traced by the host's `browser.trace`;
// skipped when the host has no browser.

fn kg_trace(url, tok, post_message) {
    try {
        return browser.trace(url, tok, post_message);
    } catch {
        return ();
    }
}

fn redirect_url(ex, name, value) {
    let pairs = [];
    let seen = false;
    let q = kg_query(ex);
    if q != "" {
        for pair in q.split("&") {
            let i = pair.index_of("=");
            let k = if i < 0 { pair } else { pair.sub_string(0, i) };
            if k == name && !seen {
                pairs.push(k + "=" + value);
                seen = true;
            } else {
                pairs.push(pair);
            }
        }
    }
    if !seen {
        pairs.push(name + "=" + value);
    }
    kg_origin(ex) + kg_path(ex) + "?" + kg_join(pairs, "&")
}

// The first navigation to the probe host, or ().
fn redirect_hit(r) {
    if type_of(r) != "map" {
        return ();
    }
    for h in r.hits {
        if (h.sink == "navigate" || h.sink == "window.open") && regex_is_match("^(https?:)?//kage-redirect\\.example(/|$)", h.arg) {
            return h;
        }
    }
    ()
}

fn check(ex) {
    let found = [];
    if ex.m != "GET" {
        return found;
    }
    for p in kg_points(ex, 10) {
        if p.kind != "query" {
            continue;
        }
        let tok = kg_token();
        let url = redirect_url(ex, p.name, "https://kage-redirect.example/" + tok);
        let r = kg_trace(url, tok, false);
        if type_of(r) != "map" {
            return found;
        }
        let h = redirect_hit(r);
        if h != () {
            found.push(kg_url_issue("dom-open-redirect", "DOM-based open redirect", "medium", "firm", #{x: "", url: url},
                "parameter " + p.name + " → " + h.sink + " " + h.arg,
                "Client-side code navigates to the parameter's value, so links on this site can send victims to any host (and javascript: URLs may run script).",
                "601", "Navigate only to relative paths or an allow-list of hosts; reject absolute, scheme-relative and javascript: URLs."));
        }
    }
    found
}
