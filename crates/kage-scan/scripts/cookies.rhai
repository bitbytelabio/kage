// Set-Cookie hygiene: Secure/HttpOnly/SameSite on session cookies, parent-domain scope,
// duplicates, persistent session cookies, and the Apache Shiro rememberMe marker.
fn rules() {
    [
        #{ id: "cookie.weak_flags", name: "Session cookie without Secure or HttpOnly", severity: "low", confidence: "firm",
           background: "A session-like cookie is set over HTTPS without Secure or HttpOnly. Without Secure it can leak over plain HTTP; without HttpOnly, script injection can steal it.",
           remediation: "Set Secure and HttpOnly on session cookies.",
           cwe: [614, 1004], references: ["https://cwe.mitre.org/data/definitions/614.html"] },
        #{ id: "cookie.no_samesite", name: "Session cookie without SameSite", severity: "low", confidence: "firm",
           background: "A session-like cookie has no SameSite attribute, SameSite=None or an invalid value. Browsers then send it on cross-site requests, which enables CSRF and cross-site leaks.",
           remediation: "Set SameSite=Lax or Strict on session cookies.",
           cwe: [1275], references: ["https://cwe.mitre.org/data/definitions/1275.html", "https://www.zaproxy.org/docs/alerts/10054/"] },
        #{ id: "cookie.parent_domain", name: "Cookie scoped to a parent domain", severity: "info", confidence: "certain",
           background: "A cookie is scoped to a parent domain of the host that set it. Every sibling subdomain receives it and can overwrite it, so one compromised subdomain affects them all.",
           remediation: "Omit the Domain attribute so the cookie stays host-only, unless sharing is required.",
           cwe: [565], references: ["https://cwe.mitre.org/data/definitions/565.html", "https://www.zaproxy.org/docs/alerts/90033/"] },
        #{ id: "cookie.duplicate", name: "Cookie set more than once", severity: "info", confidence: "certain",
           background: "One response sets the same cookie name several times. Browsers keep only one, so the application's state may differ from what it intended.",
           remediation: "Set each cookie once per response.",
           cwe: [565], references: ["https://cwe.mitre.org/data/definitions/565.html"] },
        #{ id: "cookie.persistent_session", name: "Persistent session cookie", severity: "info", confidence: "certain",
           background: "A session-like cookie has Expires or Max-Age, so it is stored on disk and survives browser restarts. On shared machines the session stays usable.",
           remediation: "Use non-persistent session cookies and enforce session lifetime server-side.",
           cwe: [539], references: ["https://cwe.mitre.org/data/definitions/539.html"] },
        #{ id: "cookie.shiro_remember_me", name: "Apache Shiro detected", severity: "info", confidence: "certain",
           background: "The response clears an Apache Shiro rememberMe cookie. Shiro's rememberMe cookie has a history of Java deserialization flaws when the encryption key is default or leaked.",
           remediation: "Keep Shiro up to date and configure a unique, secret rememberMe cipher key.",
           cwe: [502], references: ["https://cwe.mitre.org/data/definitions/502.html"] },
    ]
}
// #{ name, value, attrs } with attrs mapping lowercase attribute names to trimmed values ("" for flags).
fn parse_cookie(line) {
    let parts = line.split(";");
    let first = parts[0];
    let eq = first.index_of("=");
    let name = if eq < 0 { first } else { first.sub_string(0, eq) };
    let value = if eq < 0 { "" } else { first.sub_string(eq + 1) };
    name.trim();
    value.trim();
    let attrs = #{};
    for i in 1..parts.len() {
        let a = parts[i];
        let k = a;
        let v = "";
        let e = a.index_of("=");
        if e >= 0 { k = a.sub_string(0, e); v = a.sub_string(e + 1); }
        k.trim();
        v.trim();
        attrs[k.to_lower()] = v;
    }
    #{ name: name, value: value, attrs: attrs }
}
fn max_age(c) {
    if !c.attrs.contains("max-age") { return (); }
    let m = c.attrs["max-age"];
    if !regex_is_match(`^-?[0-9]{1,18}$`, m) { return (); }
    parse_int(m)
}
fn is_deleted(c) {
    if c.value == "" { return true; }
    let m = max_age(c);
    if type_of(m) == "i64" {
        return m <= 0;
    }
    if c.attrs.contains("expires") {
        let exp = parse_http_date(c.attrs["expires"]);
        if type_of(exp) == "i64" {
            return exp <= unix_time();
        }
    }
    false
}
fn scan(ex) {
    let out = [];
    let seen = [];
    let dup = [];
    for line in header_values(ex.resp_head, "Set-Cookie") {
        let c = parse_cookie(line);
        let name = c.name;
        if name == "" { continue; }
        let deleted = is_deleted(c);
        if deleted {
            // Clearing a cookie before setting it again is not a duplicate.
        } else if seen.contains(name) {
            if !dup.contains(name) {
                dup.push(name);
                out.push(#{ rule: "cookie.duplicate", severity: "info", title: "Cookie " + name + " set more than once", evidence: "Set-Cookie: " + name + "=… (repeated)", dedup_key: name, marker: name + "=" });
            }
        } else {
            seen.push(name);
        }
        if name == "rememberMe" && c.value == "deleteMe" {
            out.push(#{ rule: "cookie.shiro_remember_me", severity: "info", title: "Apache Shiro detected (rememberMe=deleteMe)", evidence: "Set-Cookie: rememberMe=deleteMe", dedup_key: "", marker: "rememberMe=deleteMe" });
        }
        if deleted { continue; }
        let session = regex_is_match(`(?i)sess|sid|auth|token|jwt`, name);
        if session && ex.scheme == "https" {
            let missing = [];
            if !c.attrs.contains("secure") { missing.push("Secure"); }
            if !c.attrs.contains("httponly") { missing.push("HttpOnly"); }
            if !missing.is_empty() {
                let shown = if missing.len() == 2 { "Secure and HttpOnly" } else { missing[0] };
                let listed = if missing.len() == 2 { "Secure, HttpOnly" } else { missing[0] };
                out.push(#{ rule: "cookie.weak_flags", severity: "low", title: "Session cookie " + name + " without " + shown, evidence: "Set-Cookie: " + name + "=…; missing " + listed, dedup_key: name, marker: name + "=" });
            }
        }
        if session {
            let title = "";
            if !c.attrs.contains("samesite") {
                title = "Session cookie " + name + " without SameSite";
            } else {
                let ss = c.attrs["samesite"].to_lower();
                if ss == "none" {
                    title = "Session cookie " + name + " with SameSite=None";
                } else if ss != "lax" && ss != "strict" {
                    title = "Session cookie " + name + " with invalid SameSite=" + c.attrs["samesite"];
                }
            }
            if title != "" {
                out.push(#{ rule: "cookie.no_samesite", severity: "low", title: title, evidence: "Set-Cookie: " + name + "=…", dedup_key: name, marker: name + "=" });
            }
            let m = max_age(c);
            if c.attrs.contains("expires") || (type_of(m) == "i64" && m > 0) {
                out.push(#{ rule: "cookie.persistent_session", severity: "info", title: "Session cookie " + name + " is persistent", evidence: "Set-Cookie: " + name + "=…; expires or max-age set", dedup_key: name, marker: name + "=" });
            }
        }
        if c.attrs.contains("domain") {
            let d = c.attrs["domain"].to_lower();
            if d.starts_with(".") { d = d.sub_string(1); }
            if d != "" && d != ex.host && ex.host.ends_with("." + d) {
                out.push(#{ rule: "cookie.parent_domain", severity: "info", title: "Cookie " + name + " scoped to parent domain " + d, evidence: "Set-Cookie: " + name + "=…; Domain=" + c.attrs["domain"], dedup_key: name + "@" + d, marker: name + "=" });
            }
        }
    }
    out
}
