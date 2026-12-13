// DOM-based XSS (CWE-79): a query parameter or the fragment reaches an HTML or script sink in
// the browser. Traced by the host's `browser.trace` (sink hooks in the page); skipped when the
// host has no browser.

fn kg_trace(url, tok, post_message) {
    try {
        return browser.trace(url, tok, post_message);
    } catch {
        return ();
    }
}

fn dom_sinks() {
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval", "Function", "setTimeout", "setInterval", "srcdoc", "script.src", "jQuery.html", "jQuery.globalEval"]
}

// The exchange URL with query parameter `name` set to `value` (appended when absent).
fn dom_url(ex, name, value) {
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

// Sinks that parse HTML: an encoded value there is safe, so they need the raw markup.
fn dom_html_sinks() {
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "srcdoc", "jQuery.html"]
}

// The first hit where the payload reached a script sink, or an HTML sink with `markup`
// unencoded; ().
fn dom_hit(r, markup) {
    if type_of(r) != "map" {
        return ();
    }
    let sinks = dom_sinks();
    let html = dom_html_sinks();
    for h in r.hits {
        if h.tainted && sinks.contains(h.sink) && (!html.contains(h.sink) || h.arg.contains(markup)) {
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
    let tried = [];
    for p in kg_points(ex, 10) {
        if p.kind != "query" {
            continue;
        }
        let tok = kg_token();
        let url = dom_url(ex, p.name, "'\"><fjdx" + tok + ">");
        let r = kg_trace(url, tok, false);
        if type_of(r) != "map" {
            return found;
        }
        let h = dom_hit(r, "<fjdx" + tok);
        if h != () {
            found.push(kg_url_issue("dom-xss", "DOM XSS", "high", "firm", #{x: "", url: url},
                "parameter " + p.name + " reached " + h.sink + ": " + h.arg,
                "Client-side code writes the parameter into the " + h.sink + " sink without encoding, so a crafted link runs script in the victim's session.",
                "79", "Write untrusted values with textContent or setAttribute, never into HTML or script sinks; sanitize HTML with a vetted library (DOMPurify)."));
        }
        tried.push(p.name);
    }
    let tok = kg_token();
    let url = kg_origin(ex) + kg_target(ex) + "#<img src=x data-fj=" + tok + ">";
    let h = dom_hit(kg_trace(url, tok, false), "<img src=x data-fj=" + tok);
    if h != () {
        found.push(kg_url_issue("dom-xss", "DOM XSS", "high", "firm", #{x: "", url: url},
            "location.hash reached " + h.sink + ": " + h.arg,
            "Client-side code writes the URL fragment into the " + h.sink + " sink without encoding, so a crafted link runs script in the victim's session.",
            "79", "Write untrusted values with textContent or setAttribute, never into HTML or script sinks; sanitize HTML with a vetted library (DOMPurify)."));
    }
    found
}
