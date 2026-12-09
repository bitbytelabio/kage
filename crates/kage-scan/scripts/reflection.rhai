// Request parameters echoed back: open redirects, redirect bodies, charsets, cookies, HTML
// attributes, event handlers, and the page body.
fn rules() {
    [
        #{ id: "redirect.user_controlled", name: "Open redirect", severity: "medium", confidence: "firm",
           background: "A redirect's Location points to a foreign host taken from a request parameter. Attackers can send links on the trusted domain that land victims on a phishing site.",
           remediation: "Redirect only to relative paths or an allow-list of destinations.",
           cwe: [601], references: ["https://cwe.mitre.org/data/definitions/601.html", "https://www.zaproxy.org/docs/alerts/10028/"] },
        #{ id: "redirect.big_body", name: "Redirect with a large body", severity: "low", confidence: "firm",
           background: "A redirect response carries a substantial body or several links. Clients that ignore the redirect can read content that was meant to be protected by it.",
           remediation: "Stop processing after sending a redirect and return an empty or minimal body.",
           cwe: [201], references: ["https://cwe.mitre.org/data/definitions/201.html", "https://www.zaproxy.org/docs/alerts/10044/"] },
        #{ id: "reflection.charset", name: "User-controlled charset", severity: "info", confidence: "firm",
           background: "The response charset equals a request parameter's value. An attacker who controls the charset can pick encodings such as UTF-7 that smuggle script past filters.",
           remediation: "Never take the response charset from request input; always use a fixed charset.",
           cwe: [20], references: ["https://cwe.mitre.org/data/definitions/20.html", "https://www.zaproxy.org/docs/alerts/10030/"] },
        #{ id: "cookie.user_controlled", name: "User-controlled cookie", severity: "info", confidence: "tentative",
           background: "A cookie set by the response contains a request parameter's value. If the value is not validated, attackers can inject cookie attributes or fixate session state.",
           remediation: "Validate or encode parameter values before writing them into cookies.",
           cwe: [565], references: ["https://cwe.mitre.org/data/definitions/565.html", "https://www.zaproxy.org/docs/alerts/10029/"] },
        #{ id: "cookie.password_value", name: "Password stored in a cookie", severity: "medium", confidence: "firm",
           background: "A cookie set by the response contains the password submitted in the request. Cookies are stored on the client and sent on every request, so the password is exposed repeatedly.",
           remediation: "Never store passwords in cookies; issue an opaque session token instead.",
           cwe: [315], references: ["https://cwe.mitre.org/data/definitions/315.html"] },
        #{ id: "reflection.js_event", name: "Parameter reflected in an event handler", severity: "low", confidence: "firm",
           background: "A request parameter is echoed inside an on* event handler attribute. Without strict escaping, an attacker can inject script that runs on the event.",
           remediation: "Avoid reflecting input into event handlers; if unavoidable, JavaScript-encode and then HTML-attribute-encode it.",
           cwe: [20], references: ["https://cwe.mitre.org/data/definitions/20.html", "https://www.zaproxy.org/docs/alerts/10043/"] },
        #{ id: "reflection.html_attribute", name: "Parameter reflected in an HTML attribute", severity: "info", confidence: "firm",
           background: "A request parameter is echoed inside an HTML attribute value. If quotes are not encoded, an attacker can break out and add event handlers.",
           remediation: "HTML-attribute-encode reflected values and always quote attributes.",
           cwe: [20], references: ["https://cwe.mitre.org/data/definitions/20.html", "https://www.zaproxy.org/docs/alerts/10031/"] },
        #{ id: "reflection.input_returned", name: "Parameter reflected in the page", severity: "info", confidence: "tentative",
           background: "A request parameter is echoed in the HTML body. Reflection points are where reflected XSS occurs when output encoding is missing.",
           remediation: "HTML-encode every reflected value for its output context.",
           cwe: [20, 79], references: ["https://cwe.mitre.org/data/definitions/20.html", "https://cwe.mitre.org/data/definitions/79.html"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}
fn query_of(url) {
    let u = url;
    let i = u.index_of("#");
    if i >= 0 { u = u.sub_string(0, i); }
    let q = u.index_of("?");
    if q < 0 { "" } else { u.sub_string(q + 1) }
}
fn abs_host(u, ex) {
    if u.starts_with("//") { return host_of(ex.scheme + ":" + u); }
    let l = u.to_lower();
    if l.starts_with("http://") || l.starts_with("https://") { return host_of(u); }
    ""
}
fn params(ex) {
    let out = [];
    let sources = [#{ src: "query", q: query_of(ex.url) }];
    let ct = header(ex.req_head, "Content-Type");
    if type_of(ct) == "string" && ct.to_lower().contains("application/x-www-form-urlencoded") {
        sources.push(#{ src: "body", q: ex.req_body });
    }
    for s in sources {
        let m = query_parse(s.q);
        for k in m.keys() {
            for v in m[k] {
                if out.len() >= 30 { return out; }
                out.push(#{ name: k, value: v, src: s.src });
            }
        }
    }
    out
}
fn charset_of(ex) {
    let hc = regex_captures_all(`(?i)charset=["']?([^;"'\s]+)`, ex.content_type);
    if !hc.is_empty() { return hc[0][1]; }
    let mc = regex_captures_all(`(?i)<meta[^>]*charset\s*=\s*["']?([A-Za-z0-9_:.-]+)`, ex.resp_body.sub_string(0, 2048));
    if !mc.is_empty() { return mc[0][1]; }
    ""
}
fn redirects(ex, ps) {
    let out = [];
    if ex.status < 300 || ex.status > 399 { return out; }
    let loc = header(ex.resp_head, "Location");
    if type_of(loc) != "string" { return out; }
    let abs = if loc.starts_with("//") { ex.scheme + ":" + loc } else { loc };
    let lh = host_of(abs);
    if lh != "" && lh != ex.host {
        for p in ps {
            let v = p.value;
            let vl = v.to_lower();
            if !(vl.starts_with("http://") || vl.starts_with("https://") || vl.starts_with("//")) { continue; }
            if loc.starts_with(v) || abs_host(v, ex) == lh {
                out.push(#{ rule: "redirect.user_controlled", severity: "medium", title: "Redirect target controlled by parameter " + p.name, evidence: p.name + "=" + v + " -> Location: " + loc, dedup_key: ex.url_template + ":" + p.name, marker: loc });
                break;
            }
        }
    }
    if ex.resp_body.len() > loc.len() + 1000 || regex_find_all(`(?i)href\s*=`, ex.resp_body).len() >= 2 {
        out.push(#{ rule: "redirect.big_body", severity: "low", title: "Redirect response carries a body", evidence: ex.status.to_string() + " to " + loc + " with " + ex.resp_body.len().to_string() + " chars of body", dedup_key: ex.url_template });
    }
    out
}
fn cookies(ex, ps) {
    let out = [];
    for line in header_values(ex.resp_head, "Set-Cookie") {
        let first = line.split(";")[0];
        let eq = first.index_of("=");
        if eq < 0 { continue; }
        let cn = first.sub_string(0, eq);
        let cv = first.sub_string(eq + 1);
        cn.trim();
        cv.trim();
        for p in ps {
            let v = p.value;
            let n = p.name.to_lower();
            let pw_name = ["pass", "password", "passwd", "pwd", "passphrase"].contains(n) || n.contains("password");
            if pw_name && cv.contains(v) {
                out.push(#{ rule: "cookie.password_value", severity: "medium", title: "Password parameter " + p.name + " stored in cookie " + cn, evidence: "Set-Cookie: " + cn + "=… contains " + p.name, dedup_key: cn, marker: cn + "=" });
            } else if !pw_name && (cv.contains(v) || cn == v) {
                out.push(#{ rule: "cookie.user_controlled", severity: "info", title: "Cookie " + cn + " set from parameter " + p.name, evidence: p.name + "=" + v + " -> Set-Cookie: " + cn, dedup_key: cn + ":" + p.name, marker: v });
            }
        }
    }
    out
}
fn reflections(ex, ps) {
    let out = [];
    let body = ex.resp_body;
    for p in ps {
        let v = p.value;
        let idx = body.index_of(v);
        if idx < 0 { continue; }
        let start = if idx > 300 { idx - 300 } else { 0 };
        let win = body.sub_string(start, idx - start);
        let m = regex_captures_all(`(?s)<[A-Za-z][^<>]*\s([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"[^"]*|'[^']*|[^\s"'<>]*)$`, win);
        if !m.is_empty() {
            let a = m[0][1];
            let rule = if a.to_lower().starts_with("on") { "reflection.js_event" } else { "reflection.html_attribute" };
            let sev = if rule == "reflection.js_event" { "low" } else { "info" };
            out.push(#{ rule: rule, severity: sev, title: "Parameter " + p.name + " reflected in attribute " + a, evidence: p.name + "=" + v, dedup_key: ex.url_template + ":" + p.name, marker: v });
        } else if v.len() >= 6 {
            out.push(#{ rule: "reflection.input_returned", severity: "info", title: "Parameter " + p.name + " reflected in response body", evidence: p.name + "=" + v, dedup_key: ex.url_template + ":" + p.name, marker: v });
        }
    }
    out
}
fn scan(ex) {
    let ps = [];
    for p in params(ex) {
        if p.value.len() < 4 || ["true", "false", "null", "none", "undefined"].contains(p.value.to_lower()) { continue; }
        ps.push(p);
    }
    let out = redirects(ex, ps);
    if ps.is_empty() { return out; }
    let cs = charset_of(ex).to_lower();
    if cs != "" {
        for p in ps {
            if p.value.to_lower() == cs {
                out.push(#{ rule: "reflection.charset", severity: "info", title: "Response charset set from parameter " + p.name, evidence: p.name + "=" + p.value + " -> charset " + cs, dedup_key: ex.url_template + ":" + p.name, marker: p.value });
                break;
            }
        }
    }
    out += cookies(ex, ps);
    if is_html(ex) { out += reflections(ex, ps); }
    out
}
