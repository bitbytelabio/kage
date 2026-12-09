// Sensitive data in URLs and cleartext authentication: session ids and passwords in query
// strings, sensitive parameters, leaks through Referer, HTTP auth over plain HTTP, the OAuth
// password grant, and SQL statements in request parameters.
fn rules() {
    [
        #{ id: "url.session_id", name: "Session id in URL", severity: "medium", confidence: "firm",
           background: "A session identifier is carried in the URL. URLs end up in logs, browser history and Referer headers, so the session can be hijacked.",
           remediation: "Keep session ids in cookies only and disable URL rewriting.",
           cwe: [598], references: ["https://cwe.mitre.org/data/definitions/598.html", "https://www.zaproxy.org/docs/alerts/3/"] },
        #{ id: "url.password_in_query", name: "Password in URL", severity: "low", confidence: "certain",
           background: "A password is sent in a URL query string. URLs are logged by servers and proxies, stored in history and leaked through Referer.",
           remediation: "Send passwords only in POST bodies over HTTPS.",
           cwe: [598], references: ["https://cwe.mitre.org/data/definitions/598.html"] },
        #{ id: "url.sensitive_param", name: "Sensitive information in URL", severity: "info", confidence: "firm",
           background: "A URL carries a user name, email address or token. URLs are logged, cached and sent to third parties in Referer headers.",
           remediation: "Move sensitive values into POST bodies or headers.",
           cwe: [598], references: ["https://cwe.mitre.org/data/definitions/598.html", "https://www.zaproxy.org/docs/alerts/10024/"] },
        #{ id: "referer.sensitive_leak", name: "Sensitive information leaked in Referer", severity: "low", confidence: "firm",
           background: "A request to this host carries a Referer from another site whose query string holds a token, password or user identifier. That site leaks the value to every site it links to.",
           remediation: "Remove sensitive values from URLs and send Referrer-Policy: strict-origin-when-cross-origin.",
           cwe: [598], references: ["https://cwe.mitre.org/data/definitions/598.html", "https://www.zaproxy.org/docs/alerts/10025/"] },
        #{ id: "auth.cleartext", name: "HTTP authentication over cleartext", severity: "medium", confidence: "certain",
           background: "Basic, Digest, NTLM or Negotiate authentication is used over plain HTTP. Basic credentials are readable on the network and the others can be relayed or cracked.",
           remediation: "Serve authenticated endpoints only over HTTPS.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html", "https://www.zaproxy.org/docs/alerts/10105/"] },
        #{ id: "auth.oauth_password_grant", name: "OAuth resource owner password grant", severity: "medium", confidence: "certain",
           background: "The client uses the OAuth password grant, handing the user's password to the client. The grant is deprecated because it exposes credentials and cannot support MFA.",
           remediation: "Use the authorization code flow with PKCE.",
           cwe: [522], references: ["https://cwe.mitre.org/data/definitions/522.html"] },
        #{ id: "request.sql_statement", name: "SQL statement in request parameter", severity: "medium", confidence: "tentative",
           background: "A request parameter carries a full SQL statement. The client may be building queries that the server executes, which allows arbitrary SQL.",
           remediation: "Build queries on the server from validated parameters; never accept SQL from clients.",
           cwe: [598, 89], references: ["https://cwe.mitre.org/data/definitions/598.html", "https://portswigger.net/kb/issues/00400480_sql-statement-in-request-parameter"] },
    ]
}
fn query_of(url) {
    let u = url;
    let i = u.index_of("#");
    if i >= 0 { u = u.sub_string(0, i); }
    let q = u.index_of("?");
    if q < 0 { "" } else { u.sub_string(q + 1) }
}
fn is_loopback(h) {
    ["localhost", "127.0.0.1", "::1"].contains(h) || h.ends_with(".localhost")
}
fn session_names() {
    ["jsessionid", "phpsessid", "asp.net_sessionid", "aspsessionid", "sessionid", "session_id", "sessid", "sid", "cfid", "cftoken", "siteserver", "zenid"]
}
fn password_names() {
    ["pass", "password", "passwd", "pwd", "passphrase"]
}
fn sensitive_names() {
    ["user", "username", "login", "email", "token", "access_token", "id_token", "refresh_token", "auth", "api_key", "apikey", "secret", "ticket"]
}
fn first_value(vals) {
    for v in vals { if v != "" { return v; } }
    ""
}
fn first_word(v) {
    let w = regex_find(`\S+`, v);
    if type_of(w) == "string" { w } else { "" }
}
fn scan(ex) {
    let out = [];
    let qs = query_parse(query_of(ex.url));
    let ct = header(ex.req_head, "Content-Type");
    let bq = if type_of(ct) == "string" && ct.to_lower().contains("application/x-www-form-urlencoded") { query_parse(ex.req_body) } else { #{} };
    let sql = 0;
    for params in [qs, bq] {
        for k in params.keys() {
            if sql >= 3 { break; }
            let texts = [k];
            texts += params[k];
            for t in texts {
                if type_of(regex_find(`(?i)\b(?:select[ \t\r\n]+[A-Za-z0-9_*,.\x60"\[\]() \t\r\n]{1,200}?[ \t\r\n]+from[ \t\r\n]+[A-Za-z0-9_.\x60"\[\]]+(?:[ \t\r\n]+(?:where|order[ \t\r\n]+by|group[ \t\r\n]+by|limit|join|inner|left)\b|[ \t\r\n]*(?:;|$))|insert[ \t\r\n]+into[ \t\r\n]+[A-Za-z0-9_.\x60"\[\]]+[ \t\r\n]*(?:\(|values\b|select\b)|update[ \t\r\n]+[A-Za-z0-9_.\x60"\[\]]+[ \t\r\n]+set[ \t\r\n]+[A-Za-z0-9_.\x60"\[\]]+[ \t\r\n]*=|delete[ \t\r\n]+from[ \t\r\n]+[A-Za-z0-9_.\x60"\[\]]+(?:[ \t\r\n]+where\b|[ \t\r\n]*(?:;|$))|union[ \t\r\n]+(?:all[ \t\r\n]+)?select\b)`, t)) != "string" { continue; }
                sql += 1;
                let v = if t == k { first_value(params[k]) } else { t };
                out.push(#{ rule: "request.sql_statement", severity: "medium", title: "SQL statement in parameter " + k, evidence: k + "=" + v.sub_string(0, 120), dedup_key: ex.url_template + "|" + k, marker: k + "=", marker_part: "request" });
                break;
            }
        }
    }
    let reported = [];
    for k in qs.keys() {
        let n = k.to_lower();
        let v = first_value(qs[k]);
        if (session_names().contains(n) || n.starts_with("aspsessionid")) && v.len() > 8 {
            reported.push(n);
            out.push(#{ rule: "url.session_id", severity: "medium", title: "Session id " + k + " in URL", evidence: k + "=" + mask_secret(v), dedup_key: n, marker: k, marker_part: "request" });
        } else if password_names().contains(n) && v != "" {
            reported.push(n);
            out.push(#{ rule: "url.password_in_query", severity: "low", title: "Password parameter " + k + " in URL", evidence: k + "=" + mask_secret(v), dedup_key: n, marker: k + "=", marker_part: "request" });
        }
    }
    let path_sid = regex_captures_all(`(?i);(jsessionid)=([^?#/;]+)`, ex.url);
    if !path_sid.is_empty() && path_sid[0][2].len() > 8 && !reported.contains("jsessionid") {
        reported.push("jsessionid");
        out.push(#{ rule: "url.session_id", severity: "medium", title: "Session id jsessionid in URL path", evidence: path_sid[0][1] + "=" + mask_secret(path_sid[0][2]), dedup_key: "jsessionid", marker: path_sid[0][1], marker_part: "request" });
    }
    for k in qs.keys() {
        let n = k.to_lower();
        if reported.contains(n) { continue; }
        let v = first_value(qs[k]);
        if sensitive_names().contains(n) || regex_is_match(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`, v) {
            out.push(#{ rule: "url.sensitive_param", severity: "info", title: "Sensitive parameter " + k + " in URL", evidence: k + "=" + mask_secret(v), dedup_key: n, marker: k + "=", marker_part: "request" });
        }
    }
    if ex.status >= 300 && ex.status < 400 {
        let loc = header(ex.resp_head, "Location");
        if type_of(loc) == "string" {
            let lq = query_parse(query_of(loc));
            for k in lq.keys() {
                if password_names().contains(k.to_lower()) && first_value(lq[k]) != "" {
                    out.push(#{ rule: "url.password_in_query", severity: "low", title: "Password returned in redirect URL", evidence: "Location: …" + k + "=…", dedup_key: "location:" + k.to_lower(), marker: k + "=" });
                    break;
                }
            }
        }
    }
    let referer = header(ex.req_head, "Referer");
    if type_of(referer) == "string" {
        let rh = host_of(referer);
        if rh != "" && rh != ex.host {
            let rq = query_parse(query_of(referer));
            for k in rq.keys() {
                let n = k.to_lower();
                if first_value(rq[k]) == "" { continue; }
                if session_names().contains(n) || password_names().contains(n) || sensitive_names().contains(n) {
                    out.push(#{ rule: "referer.sensitive_leak", severity: "low", title: "Referer from " + rh + " leaks " + k, evidence: "Referer: " + rh + " …" + k + "=…", dedup_key: rh + ":" + n, marker: k + "=", marker_part: "request" });
                }
            }
        }
    }
    if ex.scheme == "http" && !is_loopback(ex.host) {
        let a = header(ex.req_head, "Authorization");
        if type_of(a) == "string" {
            let w = first_word(a);
            if ["basic", "digest", "ntlm", "negotiate"].contains(w.to_lower()) {
                out.push(#{ rule: "auth.cleartext", severity: "medium", title: w + " authentication sent over HTTP", evidence: "Authorization: " + w + " …", dedup_key: w.to_lower(), marker: w, marker_part: "request" });
            }
        }
        for c in header_values(ex.resp_head, "WWW-Authenticate") {
            let w = first_word(c);
            if ["basic", "digest"].contains(w.to_lower()) {
                out.push(#{ rule: "auth.cleartext", severity: "medium", title: w + " authentication requested over HTTP", evidence: "WWW-Authenticate: " + c, dedup_key: w.to_lower(), marker: w });
                break;
            }
        }
    }
    let grant = "";
    if qs.contains("grant_type") {
        for v in qs["grant_type"] {
            if v.to_lower() == "password" { grant = "query"; }
        }
    }
    if grant == "" && bq.contains("grant_type") {
        for v in bq["grant_type"] {
            if v.to_lower() == "password" { grant = "body"; }
        }
    }
    if grant != "" {
        let sev = if grant == "query" && ex.method == "GET" { "high" } else { "medium" };
        out.push(#{ rule: "auth.oauth_password_grant", severity: sev, title: "OAuth password grant used (in " + grant + ")", evidence: ex.method + " " + ex.url_template + " grant_type=password", dedup_key: ex.url_template, marker: "grant_type", marker_part: "request" });
    }
    out
}
