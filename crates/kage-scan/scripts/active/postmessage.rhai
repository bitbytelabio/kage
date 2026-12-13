// postMessage handlers (CWE-79, CWE-601): a message from any origin reaches an HTML/script
// sink or a navigation. The host's `browser.trace` delivers canary messages from a foreign
// origin to the page; skipped when the host has no browser.

fn kg_trace(url, tok, post_message) {
    try {
        return browser.trace(url, tok, post_message);
    } catch {
        return ();
    }
}

fn pm_sinks() {
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval", "Function", "setTimeout", "setInterval", "srcdoc", "script.src", "jQuery.html", "jQuery.globalEval"]
}

// Sinks that parse HTML: an encoded value there is safe, so they need the raw markup.
fn pm_html_sinks() {
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "srcdoc", "jQuery.html"]
}

fn check(ex) {
    let found = [];
    let tok = kg_token();
    // The page itself when it is HTML (its listeners), else the origin's root page.
    let ct = ex.content_type;
    let html = type_of(ct) == "string" && ct.to_lower().contains("html");
    let url = if html { ex.url } else { kg_origin(ex) + "/" };
    let markup = "<img src=x data-c=" + tok;
    let r = kg_trace(url, tok, true);
    if type_of(r) != "map" {
        return found;
    }
    let xss = false;
    let redirect = false;
    for h in r.hits {
        // Messages are the only source carrying the canary here (the URL has none).
        if !xss && h.tainted && pm_sinks().contains(h.sink) && (!pm_html_sinks().contains(h.sink) || h.arg.contains(markup)) {
            xss = true;
            found.push(kg_url_issue("postmessage-xss", "postMessage XSS", "high", "firm", #{x: "", url: url},
                "a message from https://kage-attacker.example reached " + h.sink + ": " + h.arg,
                "A message listener writes message data into the " + h.sink + " sink without checking the sender's origin, so any page that frames or opens this one can run script in it.",
                "79", "Check event.origin against an allow-list in every message listener and never write message data into HTML or script sinks."));
        }
        if !redirect && (h.sink == "navigate" || h.sink == "window.open") && h.arg.contains("kage-redirect.example/" + tok) {
            redirect = true;
            found.push(kg_url_issue("postmessage-redirect", "postMessage open redirect", "medium", "firm", #{x: "", url: url},
                "a message from https://kage-attacker.example → " + h.sink + " " + h.arg,
                "A message listener navigates to a URL from message data without checking the sender's origin, so any page that frames or opens this one can redirect it (javascript: URLs may run script).",
                "601", "Check event.origin against an allow-list in every message listener and navigate only to allow-listed URLs."));
        }
    }
    found
}
