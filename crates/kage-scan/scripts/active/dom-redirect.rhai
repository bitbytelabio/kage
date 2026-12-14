// DOM-based open redirect (CWE-601): a query parameter or the fragment chooses where the page
// navigates in the browser (location, window.open). Traced by the host's `browser.trace`;
// skipped when the host has no browser.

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
    if ex.method != "GET" {
        return found;
    }
    let page = kg_origin(ex) + kg_path(ex);
    for p in kg_points(ex, 10) {
        if p.kind != "query" {
            continue;
        }
        let tok = kg_token();
        let url = kg_set_query(ex, p.name, "https://kage-redirect.example/" + tok);
        let r = kg_trace(url, tok, false);
        if type_of(r) != "map" {
            // No browser for this job.
            return found;
        }
        let h = redirect_hit(r);
        if h != () {
            found.push(kg_url_issue("dom-open-redirect", "DOM-based open redirect via query parameter " + p.name, "medium", "firm", #{x: "", url: page},
                "parameter " + p.name + " → " + h.sink + " " + h.arg,
                "Proof: " + url + ". Client-side code navigates to the parameter's value, so links on this site can send victims to any host (and javascript: URLs may run script).",
                "601", "Navigate only to relative paths or an allow-list of hosts; reject absolute, scheme-relative and javascript: URLs."));
        }
    }
    let tok = kg_token();
    let url = kg_origin(ex) + kg_target(ex) + "#https://kage-redirect.example/" + tok;
    let h = redirect_hit(kg_trace(url, tok, false));
    if h != () {
        found.push(kg_url_issue("dom-open-redirect", "DOM-based open redirect via the URL fragment", "medium", "firm", #{x: "", url: page},
            "location.hash → " + h.sink + " " + h.arg,
            "Proof: " + url + ". Client-side code navigates to the URL fragment, so links on this site can send victims to any host (and javascript: URLs may run script).",
            "601", "Navigate only to relative paths or an allow-list of hosts; reject absolute, scheme-relative and javascript: URLs."));
    }
    found
}
