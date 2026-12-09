// Caching of authenticated or cookie-setting responses.
fn rules() {
    [
        #{ id: "cache.sensitive_cacheable", name: "Authenticated response may be cached", severity: "info", confidence: "firm",
           background: "An authenticated HTTPS response lacks Cache-Control: no-store or private. Browsers and shared caches may keep it, exposing the user's data to later users of the same machine or cache.",
           remediation: "Send Cache-Control: no-store (or private) on responses with user-specific data.",
           cwe: [524], references: ["https://cwe.mitre.org/data/definitions/524.html", "https://www.zaproxy.org/docs/alerts/10015/"] },
        #{ id: "cache.hit_authenticated", name: "Authenticated response served from cache", severity: "low", confidence: "tentative",
           background: "A request with credentials got a cache hit. If the cache key ignores the credentials, one user's response can be served to another (web cache deception).",
           remediation: "Exclude authenticated responses from shared caches, or key the cache on the credentials.",
           cwe: [524], references: ["https://cwe.mitre.org/data/definitions/524.html", "https://www.zaproxy.org/docs/alerts/10050/"] },
        #{ id: "cache.set_cookie_cacheable", name: "Cacheable response sets a cookie", severity: "medium", confidence: "firm",
           background: "A response that sets a cookie is marked publicly cacheable. A shared cache can then hand that cookie, possibly a session, to other users.",
           remediation: "Mark responses that set cookies as private or no-store.",
           cwe: [524], references: ["https://cwe.mitre.org/data/definitions/524.html"] },
    ]
}
fn has_credentials(ex) {
    type_of(header(ex.req_head, "Cookie")) == "string" || type_of(header(ex.req_head, "Authorization")) == "string"
}
fn scan(ex) {
    let out = [];
    let cc = "";
    for v in header_values(ex.resp_head, "Cache-Control") {
        if cc != "" { cc += ", "; }
        cc += v;
    }
    let ccl = cc.to_lower();
    let creds = has_credentials(ex);
    let ct = ex.content_type.to_lower();
    let data_type = ct.contains("html") || ct.contains("json") || ct.contains("xml") || ct.contains("text/plain");
    if ex.scheme == "https" && ex.status == 200 && creds && data_type && !ccl.contains("no-store") && !ccl.contains("private") {
        let shown = if cc == "" { "(none)" } else { cc };
        out.push(#{ rule: "cache.sensitive_cacheable", severity: "info", title: "Authenticated response without no-store or private", evidence: "Cache-Control: " + shown, dedup_key: ex.url_template, marker: if cc == "" { "" } else { cc } });
    }
    if creds {
        for h in ["X-Cache", "X-Cache-Status", "CF-Cache-Status", "X-Proxy-Cache", "X-Drupal-Cache"] {
            let v = header(ex.resp_head, h);
            if type_of(v) == "string" && v.to_lower().contains("hit") {
                out.push(#{ rule: "cache.hit_authenticated", severity: "low", title: "Authenticated request served from cache", evidence: h + ": " + v, dedup_key: ex.url_template, marker: h + ": " + v });
                break;
            }
        }
    }
    if type_of(header(ex.resp_head, "Set-Cookie")) == "string" && regex_is_match(`(?i)public|max-age=[1-9]|s-maxage=[1-9]`, cc) && !regex_is_match(`(?i)no-store|no-cache|private`, cc) {
        out.push(#{ rule: "cache.set_cookie_cacheable", severity: "medium", title: "Cacheable response sets a cookie", evidence: "Cache-Control: " + cc, dedup_key: ex.url_template, marker: cc });
    }
    out
}
