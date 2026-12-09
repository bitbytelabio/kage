// Content-Type and charset: missing or conflicting types, sniffed content that disagrees with
// the declared type, and missing or mismatched charsets on HTML.
fn rules() {
    [
        #{ id: "content.type_missing", name: "Content-Type header missing", severity: "info", confidence: "certain",
           background: "A response with a body has no Content-Type. Browsers then sniff the type, which can turn user-supplied data into HTML or script.",
           remediation: "Send an accurate Content-Type on every response with a body.",
           cwe: [345], references: ["https://cwe.mitre.org/data/definitions/345.html", "https://www.zaproxy.org/docs/alerts/10019/"] },
        #{ id: "content.type_mismatch", name: "Content does not match Content-Type", severity: "low", confidence: "firm",
           background: "The body looks like HTML or JSON but is declared as a different type. Clients and filters that trust the declared type may mishandle it, and JSON served as HTML can render injected markup.",
           remediation: "Declare the type that matches the content (application/json for JSON, text/html only for HTML).",
           cwe: [436], references: ["https://cwe.mitre.org/data/definitions/436.html"] },
        #{ id: "content.multiple_types", name: "Conflicting Content-Type headers", severity: "info", confidence: "certain",
           background: "The response carries several different Content-Type headers. Browsers and proxies may pick different ones, which enables content sniffing and filter bypass.",
           remediation: "Send exactly one Content-Type header.",
           cwe: [436], references: ["https://cwe.mitre.org/data/definitions/436.html"] },
        #{ id: "content.charset_missing", name: "HTML charset not declared", severity: "info", confidence: "certain",
           background: "An HTML page declares no charset in its Content-Type or a meta tag. Browsers then guess the encoding, which has enabled XSS through encodings such as UTF-7.",
           remediation: "Send Content-Type: text/html; charset=utf-8, or add <meta charset=\"utf-8\"> early in the page.",
           cwe: [436], references: ["https://cwe.mitre.org/data/definitions/436.html"] },
        #{ id: "content.charset_mismatch", name: "Charset mismatch between header and meta tag", severity: "info", confidence: "certain",
           background: "The Content-Type header and the page's meta tag declare different charsets. Browsers and filters may decode the page differently, which can hide injected markup.",
           remediation: "Declare one charset consistently in the header and the meta tag.",
           cwe: [436], references: ["https://cwe.mitre.org/data/definitions/436.html", "https://www.zaproxy.org/docs/alerts/90011/"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}
fn is_document(ex) {
    is_html(ex) && ex.status >= 200 && !(ex.status >= 300 && ex.status < 400)
}
fn sniff(body) {
    let s = body.sub_string(0, 256);
    s.trim();
    s = s.to_lower();
    for p in ["<!doctype html", "<html", "<head", "<body", "<script"] {
        if s.starts_with(p) { return "html"; }
    }
    for p in ["{\"", "[{", "[\""] {
        if s.starts_with(p) { return "json"; }
    }
    ""
}
fn norm_charset(c) {
    let s = c.to_lower();
    s.replace("-", "");
    s.replace("_", "");
    s
}
fn scan(ex) {
    let out = [];
    let ct = ex.content_type;
    ct.trim();
    let ctl = ct.to_lower();
    let st = ex.status;
    let no_body_status = (st >= 100 && st < 200) || st == 204 || st == 304;
    if ct == "" && ex.resp_body != "" && !no_body_status {
        out.push(#{ rule: "content.type_missing", severity: "info", title: "Response without a Content-Type", evidence: ex.url, dedup_key: ex.url_template });
    }
    if ct != "" && !no_body_status && !(st >= 300 && st < 400) {
        let kind = sniff(ex.resp_body);
        if kind == "html" && !ctl.contains("html") && !ctl.contains("xml") {
            out.push(#{ rule: "content.type_mismatch", severity: "low", title: "Response declared as " + ct + " contains HTML", evidence: "Content-Type: " + ct, dedup_key: ex.url_template, marker: ct });
        } else if kind == "json" && ctl.contains("text/html") {
            out.push(#{ rule: "content.type_mismatch", severity: "low", title: "JSON response declared as text/html", evidence: "Content-Type: " + ct, dedup_key: ex.url_template, marker: ct });
        }
    }
    let types = [];
    for v in header_values(ex.resp_head, "Content-Type") {
        let t = v;
        t.trim();
        t = t.to_lower();
        if !types.contains(t) { types.push(t); }
    }
    if types.len() >= 2 {
        out.push(#{ rule: "content.multiple_types", severity: "info", title: "Conflicting Content-Type headers", evidence: types[0] + " vs " + types[1], dedup_key: ex.url_template, marker: "Content-Type" });
    }
    if !is_html(ex) { return out; }
    if is_document(ex) && st >= 200 && st < 300 && !ctl.contains("charset=") {
        let start = ex.resp_body.sub_string(0, 1024);
        if !start.to_lower().contains("<meta charset") && !regex_is_match(`(?i)<meta[^>]+http-equiv\s*=\s*["']?content-type[^>]+charset=`, start) {
            out.push(#{ rule: "content.charset_missing", severity: "info", title: "HTML page without a declared charset", evidence: "Content-Type: " + ct, dedup_key: "" });
        }
    }
    let hc = regex_captures_all(`(?i)charset=["']?([^;"'\s]+)`, ct);
    let mc = regex_captures_all(`(?i)<meta[^>]*charset\s*=\s*["']?([A-Za-z0-9_:.-]+)`, ex.resp_body.sub_string(0, 2048));
    if !hc.is_empty() && !mc.is_empty() {
        let h = hc[0][1];
        let m = mc[0][1];
        if norm_charset(h) != norm_charset(m) {
            out.push(#{ rule: "content.charset_mismatch", severity: "info", title: "Charset " + h + " in header but " + m + " in meta tag", evidence: "Content-Type: " + ct + "; meta charset=" + m, dedup_key: h + "|" + m, marker: m });
        }
    }
    out
}
