// Session cookies set over https without Secure or HttpOnly.
fn scan(ex) {
    if ex.scheme != "https" { return []; }
    let out = [];
    for cookie in header_values(ex.resp_head, "Set-Cookie") {
        let parts = cookie.split(";");
        let first = parts[0];
        let eq = first.index_of("=");
        if eq < 0 { continue; }
        let name = first.sub_string(0, eq);
        name.trim();
        if !regex_is_match(`(?i)sess|sid|auth|token|jwt`, name) { continue; }
        let attrs = [];
        for i in 1..parts.len() { let a = parts[i]; a.trim(); attrs.push(a.to_lower()); }
        let missing = [];
        if !attrs.contains("secure") { missing.push("Secure"); }
        if !attrs.contains("httponly") { missing.push("HttpOnly"); }
        if missing.is_empty() { continue; }
        let shown = if missing.len() == 2 { "Secure and HttpOnly" } else { missing[0] };
        let listed = if missing.len() == 2 { "Secure, HttpOnly" } else { missing[0] };
        out.push(#{ rule: "cookie.weak_flags", severity: "low", title: "Session cookie " + name + " without " + shown, evidence: "Set-Cookie: " + name + "=…; missing " + listed, dedup_key: name });
    }
    out
}
