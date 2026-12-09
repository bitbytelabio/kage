// Information disclosure: source maps, stack traces, SQL and debug errors, server-side source
// code, server file paths, private IPs, emails, card numbers, US Social Security numbers,
// password hashes, suspicious comments, directory listings, robots.txt, and passwords written to
// the browser console.
fn rules() {
    [
        #{ id: "disclosure.sourcemap", name: "JavaScript source map exposed", severity: "info", confidence: "firm",
           background: "A JavaScript file references a source map. Public source maps reveal the original client source, comments and internal paths.",
           remediation: "Do not deploy source maps publicly.",
           cwe: [540], references: ["https://cwe.mitre.org/data/definitions/540.html"] },
        #{ id: "disclosure.stack_trace", name: "Stack trace disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a stack trace. It reveals frameworks, file paths and code structure that help an attacker target the application.",
           remediation: "Disable detailed errors in production and return generic error pages.",
           cwe: [209], references: ["https://cwe.mitre.org/data/definitions/209.html"] },
        #{ id: "disclosure.sql_error", name: "SQL error message disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a database error message. It reveals the database engine and query structure, and often signals that input reaches a query unsafely (SQL injection).",
           remediation: "Use parameterized queries and return generic error pages without database messages.",
           cwe: [209], references: ["https://cwe.mitre.org/data/definitions/209.html", "https://www.zaproxy.org/docs/alerts/90022/"] },
        #{ id: "disclosure.debug_page", name: "Framework debug page", severity: "medium", confidence: "firm",
           background: "A response is a framework debug or verbose error page. These pages expose source, configuration and environment details, and some allow code execution.",
           remediation: "Turn off debug mode in production and serve generic error pages.",
           cwe: [209, 215], references: ["https://cwe.mitre.org/data/definitions/209.html", "https://cwe.mitre.org/data/definitions/215.html", "https://www.zaproxy.org/docs/alerts/10023/"] },
        #{ id: "disclosure.file_error", name: "File system error disclosed", severity: "info", confidence: "tentative",
           background: "A response contains a file system error. It reveals server paths and may indicate that input reaches a file operation (path traversal or file inclusion).",
           remediation: "Validate file names against an allow-list and return generic errors.",
           cwe: [209], references: ["https://cwe.mitre.org/data/definitions/209.html"] },
        #{ id: "disclosure.private_ip", name: "Private IP address disclosed", severity: "info", confidence: "firm",
           background: "A response from a public host contains an RFC 1918 address or an internal cloud host name. It maps the internal network for later attacks such as SSRF.",
           remediation: "Remove internal addresses from responses, headers and error messages.",
           cwe: [497], references: ["https://cwe.mitre.org/data/definitions/497.html", "https://www.zaproxy.org/docs/alerts/2/"] },
        #{ id: "disclosure.email", name: "Email address disclosed", severity: "info", confidence: "certain",
           background: "A response contains an email address. Harvested addresses feed phishing and credential-stuffing campaigns.",
           remediation: "Confirm the address is meant to be public; otherwise remove it or use a contact form.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "disclosure.credit_card", name: "Credit card number disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a number that passes the Luhn check for a payment card. Exposing card numbers breaks PCI DSS and enables fraud.",
           remediation: "Never return full card numbers; mask all but the last four digits.",
           cwe: [359], references: ["https://cwe.mitre.org/data/definitions/359.html", "https://www.zaproxy.org/docs/alerts/10062/"] },
        #{ id: "disclosure.hash", name: "Password hash disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a password hash. Attackers can crack it offline and reuse the recovered password.",
           remediation: "Never send password hashes to clients.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html", "https://www.zaproxy.org/docs/alerts/10097/"] },
        #{ id: "disclosure.suspicious_comment", name: "Suspicious comment", severity: "info", confidence: "tentative",
           background: "An HTML or JavaScript comment contains a developer note (TODO, FIXME, HACK, BUG) or a secret-related word. Such comments can reveal unfinished security work or credentials.",
           remediation: "Strip comments from production HTML and JavaScript.",
           cwe: [615], references: ["https://cwe.mitre.org/data/definitions/615.html", "https://www.zaproxy.org/docs/alerts/10027/"] },
        #{ id: "disclosure.directory_listing", name: "Directory listing", severity: "low", confidence: "firm",
           background: "The server lists a directory's contents. It reveals files that were not meant to be linked, such as backups or configuration.",
           remediation: "Disable directory listing in the web server configuration.",
           cwe: [548], references: ["https://cwe.mitre.org/data/definitions/548.html", "https://www.zaproxy.org/docs/alerts/10033/"] },
        #{ id: "disclosure.robots_txt", name: "robots.txt lists hidden paths", severity: "info", confidence: "certain",
           background: "robots.txt disallows paths, which tells everyone where sensitive or hidden content lives.",
           remediation: "Do not rely on robots.txt to hide content; protect sensitive paths with authentication.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "disclosure.password_in_js_log", name: "Password written to the browser console", severity: "low", confidence: "tentative",
           background: "Client code logs a password or secret to the console. Anyone with access to the browser, extensions or log collectors can read it.",
           remediation: "Remove logging of credentials from client code.",
           cwe: [532], references: ["https://cwe.mitre.org/data/definitions/532.html"] },
        #{ id: "disclosure.source_code", name: "Server-side source code disclosed", severity: "low", confidence: "firm",
           background: "A response contains server-side source (PHP, ASP.NET, JSP or ColdFusion tags) that should have been executed, not served. Source reveals logic, file layout and often credentials.",
           remediation: "Make sure the server executes these files instead of serving them, and keep backups and copies out of the web root.",
           cwe: [540, 200], references: ["https://cwe.mitre.org/data/definitions/540.html", "https://www.zaproxy.org/docs/alerts/10099/", "https://portswigger.net/kb/issues/006000b0_source-code-disclosure"] },
        #{ id: "disclosure.full_path", name: "Server file path disclosed", severity: "low", confidence: "tentative",
           background: "A response contains an absolute file path on the server (for example under /var/www or C:\\inetpub). It reveals the deployment layout and helps target path traversal and file inclusion.",
           remediation: "Return generic error pages and keep server paths out of responses.",
           cwe: [209], references: ["https://cwe.mitre.org/data/definitions/209.html", "https://www.zaproxy.org/docs/alerts/110009/"] },
        #{ id: "disclosure.ssn", name: "US Social Security number disclosed", severity: "medium", confidence: "tentative",
           background: "A response contains a number in the format of a US Social Security number. Exposed SSNs enable identity theft and break privacy regulations.",
           remediation: "Never return full Social Security numbers; mask all but the last four digits.",
           cwe: [359, 200], references: ["https://cwe.mitre.org/data/definitions/359.html", "https://portswigger.net/kb/issues/00600400_social-security-numbers-disclosed"] },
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
fn path_of(url) {
    let u = url;
    let i = u.index_of("#");
    if i >= 0 { u = u.sub_string(0, i); }
    i = u.index_of("?");
    if i >= 0 { u = u.sub_string(0, i); }
    let s = u.index_of("://");
    if s >= 0 {
        let rest = u.sub_string(s + 3);
        let p = rest.index_of("/");
        u = if p >= 0 { rest.sub_string(p) } else { "/" };
    }
    u.to_lower()
}
fn is_loopback(h) {
    ["localhost", "127.0.0.1", "::1"].contains(h) || h.ends_with(".localhost")
}
fn is_private_host(h) {
    regex_is_match(`^(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)`, h) || is_loopback(h)
}
fn luhn(s) {
    let digits = [];
    for ch in s.chars() { digits.push(parse_int(ch.to_string())); }
    let sum = 0;
    let alt = false;
    let i = digits.len() - 1;
    while i >= 0 {
        let d = digits[i];
        if alt {
            d *= 2;
            if d > 9 { d -= 9; }
        }
        sum += d;
        alt = !alt;
        i -= 1;
    }
    sum % 10 == 0
}
fn private_ips(ex) {
    let out = [];
    if is_private_host(ex.host) { return out; }
    let text = ex.resp_head + "\n" + ex.resp_body;
    let found = [];
    let n = 0;
    for c in regex_captures_all(`([0-9]\.)?\b(10\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|172\.(?:1[6-9]|2[0-9]|3[01])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|192\.168\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))\b(\.[0-9])?`, text) {
        n += 1;
        if n > 200 || found.len() >= 10 { break; }
        if type_of(c[1]) == "string" || type_of(c[3]) == "string" { continue; }
        if !found.contains(c[2]) { found.push(c[2]); }
    }
    for h in regex_find_all(`\bip-(?:10|172|192)-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}\b|\b[a-z0-9.-]+\.compute(?:-1)?\.internal\b`, text) {
        n += 1;
        if n > 200 || found.len() >= 10 { break; }
        if !found.contains(h) { found.push(h); }
    }
    for v in found {
        out.push(#{ rule: "disclosure.private_ip", severity: "info", title: "Private address " + v + " in a response", evidence: v, dedup_key: v, marker: v });
    }
    out
}
fn emails(ex) {
    let out = [];
    let found = [];
    let n = 0;
    for e in regex_find_all(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b`, ex.resp_body) {
        n += 1;
        if n > 200 || found.len() >= 10 { break; }
        let domain = e.sub_string(e.index_of("@") + 1).to_lower();
        let labels = domain.split(".");
        if ["png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "woff", "woff2"].contains(labels[labels.len() - 1]) { continue; }
        if ["example.com", "example.org", "example.net"].contains(domain) { continue; }
        if !found.contains(e) { found.push(e); }
    }
    for e in found {
        out.push(#{ rule: "disclosure.email", severity: "info", title: "Email address " + e + " in a response", evidence: e, dedup_key: e, marker: e });
    }
    out
}
fn cards(ex) {
    let out = [];
    let ct = ex.content_type.to_lower();
    if ct.contains("image/") || ct.contains("css") || ct.contains("font") { return out; }
    let n = 0;
    let reported = [];
    for c in regex_captures_all(`([._-])?\b((?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|2(?:2[2-9][1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720)[0-9]{12}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35[0-9]{3})[0-9]{11}))\b(\.[0-9])?`, ex.resp_body) {
        n += 1;
        if n > 20 || reported.len() >= 5 { break; }
        if type_of(c[1]) == "string" || type_of(c[3]) == "string" { continue; }
        let num = c[2];
        if reported.contains(num) || !luhn(num) { continue; }
        reported.push(num);
        out.push(#{ rule: "disclosure.credit_card", severity: "medium", title: "Credit card number in a response", evidence: mask_secret(num), dedup_key: num, marker: num });
    }
    out
}
fn ssns(ex) {
    let out = [];
    let ct = ex.content_type.to_lower();
    if ct.contains("image/") || ct.contains("css") || ct.contains("font") || is_javascript(ex) { return out; }
    let n = 0;
    let reported = [];
    for c in regex_captures_all(`\b([0-9]{3})-([0-9]{2})-([0-9]{4})\b`, ex.resp_body) {
        n += 1;
        if n > 50 || reported.len() >= 3 { break; }
        if c[1] == "000" || c[1] == "666" || c[1].starts_with("9") || c[2] == "00" || c[3] == "0000" { continue; }
        let num = c[0];
        if reported.contains(num) { continue; }
        reported.push(num);
        out.push(#{ rule: "disclosure.ssn", severity: "medium", title: "Social Security number in a response", evidence: mask_secret(num), dedup_key: num, marker: num });
    }
    out
}
fn hashes(ex) {
    let out = [];
    let reported = [];
    for h in regex_find_all(`\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}|\$5\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{43}|\$6\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{86}|\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|pbkdf2_sha(?:1|256)\$[0-9]+\$[A-Za-z0-9./+]+\$[A-Za-z0-9./+=]+|\$LM\$[a-f0-9]{16}|\$NT\$[a-f0-9]{32}`, ex.resp_body) {
        if reported.len() >= 5 { break; }
        if reported.contains(h) { continue; }
        reported.push(h);
        out.push(#{ rule: "disclosure.hash", severity: "medium", title: "Password hash in a response", evidence: mask_secret(h), dedup_key: h, marker: h });
    }
    out
}
// The first comment holding a developer note or secret word. Each pattern only matches such
// comments, so no comment array is built on large bodies.
fn comments(ex) {
    let kinds = [];
    if is_html(ex) {
        kinds.push(#{ re: `(?s)<!--(?:[^-]|-[^-])*?(?:\b(?:TODO|FIXME|HACK|XXX|BUG)\b|(?i:\b(?:passw(?:or)?d|pwd|secret|api[_-]?key|credentials?|private[ _]key)\b))(?:[^-]|-[^-])*?-->`, open: 4, close: 3 });
    }
    if is_javascript(ex) {
        kinds.push(#{ re: `(?s)/\*(?:[^*]|\*[^/])*?(?:\b(?:TODO|FIXME|HACK|XXX|BUG)\b|(?i:\b(?:passw(?:or)?d|pwd|secret|api[_-]?key|credentials?|private[ _]key)\b))(?:[^*]|\*[^/])*?\*/`, open: 2, close: 2 });
        kinds.push(#{ re: `(?m)(?:^|[^:"'\\/])//[^\n]*?(?:\b(?:TODO|FIXME|HACK|XXX|BUG)\b|(?i:\b(?:passw(?:or)?d|pwd|secret|api[_-]?key|credentials?|private[ _]key)\b))[^\n]*`, open: -1, close: 0 });
    }
    for k in kinds {
        let m = regex_find(k.re, ex.resp_body);
        if type_of(m) != "string" { continue; }
        let start = if k.open < 0 { m.index_of("//") + 2 } else { k.open };
        let t = m.sub_string(start, m.len() - start - k.close);
        t.trim();
        let word = regex_find(`(?:\b(?:TODO|FIXME|HACK|XXX|BUG)\b|(?i:\b(?:passw(?:or)?d|pwd|secret|api[_-]?key|credentials?|private[ _]key)\b))`, t);
        let marker = if t.len() <= 200 { t } else { word };
        return [#{ rule: "disclosure.suspicious_comment", severity: "info", title: "Suspicious comment (" + word + ")", evidence: t, dedup_key: ex.url_template, marker: marker }];
    }
    []
}
fn first_hit(ex, rule, sev, title, pattern) {
    let m = regex_find(pattern, ex.resp_body);
    if type_of(m) != "string" { return []; }
    [#{ rule: rule, severity: sev, title: title, evidence: m, dedup_key: ex.url_template, marker: m }]
}
fn scan(ex) {
    let out = [];
    let js = is_javascript(ex);
    if js {
        let found = regex_find(`//[#@] sourceMappingURL=\S+`, ex.resp_body);
        if type_of(found) != "string" {
            let sm = header(ex.resp_head, "SourceMap");
            if type_of(sm) != "string" { sm = header(ex.resp_head, "X-SourceMap"); }
            if type_of(sm) == "string" { found = "SourceMap: " + sm; }
        }
        if type_of(found) == "string" {
            out.push(#{ rule: "disclosure.sourcemap", severity: "info", title: "JavaScript source map exposed", evidence: found, dedup_key: ex.url_template, marker: found });
        }
    }
    for p in [`Traceback \(most recent call last\)`, `at [\w.$]+\(\w+\.java:\d+\)`, `(?:Fatal error|Warning):.* on line \d+`, `System\.[\w.]+Exception`, `node_modules/.+:\d+:\d+`, `(?:java|javax|jakarta)\.[A-Za-z0-9.]+Exception`, `\.rb:[0-9]+:in `, `at tryModuleLoad`, `goroutine [0-9]+ \[running\]:`, `\.php on line [0-9]+`] {
        let m = regex_find(p, ex.resp_body);
        if type_of(m) == "string" {
            out.push(#{ rule: "disclosure.stack_trace", severity: "medium", title: "Stack trace in a response", evidence: m, dedup_key: ex.url_template, marker: m });
            break;
        }
    }
    // Server error pages; client bundles embed these strings in their own error handling.
    if !js {
        out += first_hit(ex, "disclosure.sql_error", "medium", "SQL error message in a response",
            `You have an error in your SQL syntax|Warning: mysqli?_[a-z_]+\(|MySqlException|com\.mysql\.jdbc|Unclosed quotation mark (?:after|before) the character string|Incorrect syntax near|Microsoft OLE DB Provider for (?:ODBC Drivers|SQL Server)|\[Microsoft\]\[ODBC|ODBC SQL Server Driver|System\.Data\.SqlClient|ORA-[0-9]{5}:|PLS-[0-9]{5}:|quoted string not properly terminated|PostgreSQL query failed|pg_query\(\)|PSQLException|ERROR:\s+syntax error at or near|SQLSTATE\[[0-9A-Z]{5}\]|SQLite3::|sqlite3\.OperationalError|SQLITE_ERROR|Microsoft JET Database Engine|DB2 SQL error|\[IBM\]\[CLI Driver\]|Dynamic SQL Error`);
        out += first_hit(ex, "disclosure.debug_page", "medium", "Framework debug page",
            `You're seeing this error because you have <code>DEBUG = True</code>|Whoops! There was an error\.|<title>Action Controller: Exception caught</title>|Server Error in '[^']*' Application\.|ASP\.NET is configured to show verbose error messages|<title>Werkzeug Debugger</title>|Symfony\\Component\\[A-Za-z\\]+Exception|Whitelabel Error Page|vendor/laravel/framework`);
        out += first_hit(ex, "disclosure.file_error", "info", "File system error in a response",
            `failed to open stream|No such file or directory|The system cannot find the (?:file|path) specified|open_basedir restriction in effect|Cannot find module '`);
        out += first_hit(ex, "disclosure.source_code", "low", "Server-side source code in a response",
            `<\?php[\s]|<%@\s*(?:Page|Control|Master|WebHandler|WebService|Application|Import|Assembly|Register|OutputCache|Language)\b|<%@\s*(?:page|include|taglib)\s|(?i:<cf(?:set|query|component|function|include)\b)`);
        let path_re = `(?:^|[^A-Za-z0-9._/~-])((?:/(?:var/www|home/[A-Za-z0-9._-]{1,32}|usr/(?:local|share|lib)|opt|srv|root|Users/[A-Za-z0-9._-]{1,32}|Library/WebServer)/|[A-Za-z]:\\(?:inetpub|Windows|Users|Program Files(?: \(x86\))?|xampp|wamp64|wamp)\\)[A-Za-z0-9._/\\-]{1,160}\.(?:php|phtml|inc|py|rb|java|jsp|class|aspx?|cs|vb|go|pl|cgi|conf|ini|log|ya?ml|json|xml|ts))\b`;
        let fm = regex_find(path_re, ex.resp_body);
        if type_of(fm) == "string" {
            let p = regex_captures_all(path_re, fm)[0][1];
            out.push(#{ rule: "disclosure.full_path", severity: "low", title: "Server file path in a response", evidence: p, dedup_key: ex.url_template, marker: p });
        }
    }
    out += first_hit(ex, "disclosure.directory_listing", "low", "Directory listing",
        `<title>Index of /|<h1>Index of /|\[To Parent Directory\]|<title>Directory Listing For /|<title>Directory listing for /`);
    out += private_ips(ex);
    out += emails(ex);
    out += cards(ex);
    out += ssns(ex);
    out += hashes(ex);
    out += comments(ex);
    if ex.status == 200 && path_of(ex.url).ends_with("/robots.txt") {
        let lines = regex_find_all(`(?im)^\s*disallow:\s*\S+`, ex.resp_body);
        if !lines.is_empty() {
            let shown = "";
            for i in 0..lines.len() {
                if i >= 5 { break; }
                let l = lines[i];
                l.trim();
                if shown != "" { shown += "; "; }
                shown += l;
            }
            out.push(#{ rule: "disclosure.robots_txt", severity: "info", title: "robots.txt disallows paths", evidence: shown, dedup_key: "" });
        }
    }
    if js || is_html(ex) {
        out += first_hit(ex, "disclosure.password_in_js_log", "low", "Password written to the browser console",
            `(?i)\b(?:console\.(?:log|info|warn|error|debug|table|trace)|logger\.(?:log|info|warn|error|debug))\s*\([^;\n]{0,120}?\b(?:passw(?:or)?d|pwd|client_?secret|api_?key)\b`);
    }
    out
}
