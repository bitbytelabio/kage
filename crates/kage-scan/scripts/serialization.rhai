// Serialized objects (Java, .NET, PHP, Ruby, Python) in parameters, cookies and bodies, and
// unencrypted JSF view state.
fn rules() {
    [
        #{ id: "serialization.object", name: "Serialized object in traffic", severity: "high", confidence: "firm",
           background: "A request or response carries a native serialized object (Java, .NET BinaryFormatter, PHP, Ruby Marshal or Python pickle). If the server deserializes client-supplied data, a crafted object can execute code.",
           remediation: "Do not deserialize client-controlled data with native serializers; use JSON with a strict schema, or sign and verify the data.",
           cwe: [502], references: ["https://cwe.mitre.org/data/definitions/502.html"] },
        #{ id: "serialization.jsf_viewstate", name: "Unencrypted JSF ViewState", severity: "medium", confidence: "firm",
           background: "The page's javax.faces.ViewState is a plain (or gzipped) serialized Java object. Clients can read and tamper with it, and older JSF versions deserialize it into code execution.",
           remediation: "Enable ViewState encryption and MAC (or server-side state saving).",
           cwe: [642, 502], references: ["https://cwe.mitre.org/data/definitions/642.html", "https://cwe.mitre.org/data/definitions/502.html", "https://www.zaproxy.org/docs/alerts/90001/"] },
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
fn urlencoded(ex) {
    let ct = header(ex.req_head, "Content-Type");
    type_of(ct) == "string" && ct.to_lower().contains("application/x-www-form-urlencoded")
}
fn params(ex) {
    let out = [];
    let sources = [#{ src: "query", q: query_of(ex.url) }];
    if urlencoded(ex) { sources.push(#{ src: "body", q: ex.req_body }); }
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
fn kind(s) {
    if s.starts_with("rO0AB") { return "Java serialized object"; }
    if regex_is_match(`(?i)^aced0005`, s) { return "Java serialized object (hex)"; }
    if s.starts_with("AAEAAAD/////") { return ".NET BinaryFormatter object"; }
    if regex_is_match(`^[Oa]:[0-9]+:[{"]`, s) { return "PHP serialized object"; }
    if s.starts_with("BAh") && s.len() >= 12 { return "Ruby Marshal object"; }
    if regex_is_match(`^gA(?:J[A-Za-z0-9+/]|N[A-Za-z0-9+/]|SV|WV)[A-Za-z0-9+/=]{12,}$`, s) { return "Python pickle"; }
    ""
}
fn request_hit(k, src, name, marker) {
    let where = if name == "" { src } else { src + " " + name };
    #{ rule: "serialization.object", severity: "high", title: k + " in request " + where, evidence: where + ": " + k, dedup_key: k + ":" + name, marker: marker, marker_part: "request" }
}
fn scan(ex) {
    let out = [];
    for p in params(ex) {
        let k = kind(p.value);
        if k != "" { out.push(request_hit(k, p.src, p.name, p.name + "=")); }
    }
    let cookie = header(ex.req_head, "Cookie");
    if type_of(cookie) == "string" {
        for part in cookie.split(";") {
            let c = part;
            c.trim();
            let eq = c.index_of("=");
            if eq < 0 { continue; }
            let name = c.sub_string(0, eq);
            let k = kind(c.sub_string(eq + 1));
            if k != "" { out.push(request_hit(k, "cookie", name, name + "=")); }
        }
    }
    if !urlencoded(ex) && ex.req_body != "" {
        let m = regex_find(`rO0AB[A-Za-z0-9+/=]{8,}|AAEAAAD/////[A-Za-z0-9+/=]*|O:[0-9]+:"[A-Za-z_\\][A-Za-z0-9_\\]*":[0-9]+:\{`, ex.req_body);
        if type_of(m) == "string" {
            out.push(request_hit(kind(m), "body", "", m.sub_string(0, 40)));
        }
    }
    let r = regex_find(`rO0AB[A-Za-z0-9+/]{0,30}|AAEAAAD/////|O:[0-9]+:"[A-Za-z_\\][A-Za-z0-9_\\]*":[0-9]+:\{`, ex.resp_body);
    if type_of(r) == "string" {
        out.push(#{ rule: "serialization.object", severity: "medium", title: kind(r) + " in a response", evidence: r, dedup_key: ex.url_template, marker: r });
    }
    if is_html(ex) {
        let v = "";
        for p in [`(?i)name\s*=\s*["']javax\.faces\.ViewState["'][^>]*value\s*=\s*["']([^"']+)`, `(?i)value\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']javax\.faces\.ViewState`] {
            let m = regex_captures_all(p, ex.resp_body);
            if !m.is_empty() { v = m[0][1]; break; }
        }
        if v.starts_with("rO0") || v.starts_with("H4sI") {
            out.push(#{ rule: "serialization.jsf_viewstate", severity: "medium", title: "JSF ViewState is not encrypted", evidence: v.sub_string(0, 40), dedup_key: ex.url_template, marker: v.sub_string(0, 40) });
        }
    }
    out
}
