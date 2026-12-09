// DOM XSS candidates: URL-controlled sources flowing into HTML/script sinks, and message
// handlers that never check the sender's origin.
fn rules() {
    [
        #{ id: "dom.source_sink", name: "DOM XSS source flows into a sink", severity: "low", confidence: "tentative",
           background: "Client code passes a URL-controlled value (location.hash, location.search, document.referrer, window.name) into an HTML or script sink such as innerHTML, document.write or eval. An attacker-crafted link can then run script in the page.",
           remediation: "Treat URL-derived values as text (textContent, safe setters) or sanitize them before reaching HTML or script sinks.",
           cwe: [79], references: ["https://cwe.mitre.org/data/definitions/79.html"] },
        #{ id: "dom.postmessage_no_origin_check", name: "postMessage handler without origin check", severity: "info", confidence: "tentative",
           background: "A message event handler does not appear to check event.origin. Any window that can reference this page can send it messages and drive its logic.",
           remediation: "Check event.origin against an allow-list before using event.data.",
           cwe: [346], references: ["https://cwe.mitre.org/data/definitions/346.html"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}
fn is_javascript(ex) {
    let ct = ex.content_type.to_lower();
    let path = ex.url.split("?")[0].split("#")[0];
    ct.contains("javascript") || ct.contains("ecmascript") || path.ends_with(".js")
}
fn scan(ex) {
    if !is_javascript(ex) && !is_html(ex) { return []; }
    let out = [];
    let body = ex.resp_body;
    let m = regex_find(`(?:\.(?:innerHTML|outerHTML)\s*\+?=|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|\beval\s*\(|\bsetTimeout\s*\(|\bsetInterval\s*\(|\bnew\s+Function\s*\(|\blocation(?:\.href)?\s*=|\.src\s*=|\$\s*\(|\bjQuery\s*\(|\.html\s*\()[^;\n{}]{0,120}?\b(?:location\.(?:hash|search)|document\.(?:URL|documentURI|baseURI|referrer)|window\.name)\b`, body);
    if type_of(m) == "string" {
        out.push(#{ rule: "dom.source_sink", severity: "low", title: "URL-controlled value reaches a DOM sink", evidence: m, dedup_key: ex.url_template, marker: m });
    }
    let h = regex_find(`(?:addEventListener\(\s*["']message["']|\bonmessage\s*=)`, body);
    if type_of(h) == "string" {
        let idx = body.index_of(h);
        let win = body.sub_string(idx, 500);
        if !win.contains("origin") {
            out.push(#{ rule: "dom.postmessage_no_origin_check", severity: "info", title: "Message handler without an origin check", evidence: win.sub_string(0, 200), dedup_key: ex.url_template, marker: h });
        }
    }
    out
}
