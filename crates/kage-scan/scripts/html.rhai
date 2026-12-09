// HTML page structure: mixed content, third-party scripts and stylesheets without SRI, known
// malicious CDNs, path-relative stylesheets, reverse tabnabbing, password forms over HTTP or GET
// and with autocomplete, forms without CSRF tokens or posting to other domains, and file upload
// fields.
fn rules() {
    [
        #{ id: "html.mixed_content", name: "Mixed content", severity: "low", confidence: "firm",
           background: "An HTTPS page loads a resource over plain HTTP. A network attacker can read or replace it; replaced scripts, styles or frames take over the page.",
           remediation: "Load every resource over HTTPS, or add Content-Security-Policy: upgrade-insecure-requests.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html", "https://www.zaproxy.org/docs/alerts/10040/"] },
        #{ id: "html.cross_domain_script", name: "Third-party script without integrity", severity: "info", confidence: "firm",
           background: "The page loads a script from another site without Subresource Integrity. Whoever controls that host can run arbitrary code in this page.",
           remediation: "Self-host the script, or add an integrity attribute with its hash and crossorigin=\"anonymous\".",
           cwe: [829], references: ["https://cwe.mitre.org/data/definitions/829.html", "https://www.zaproxy.org/docs/alerts/10017/"] },
        #{ id: "html.sri_missing", name: "Third-party stylesheet without integrity", severity: "info", confidence: "firm",
           background: "The page loads a stylesheet from another site without Subresource Integrity. A compromised host can change the page's look or exfiltrate data with CSS.",
           remediation: "Self-host the stylesheet, or add an integrity attribute with its hash.",
           cwe: [345], references: ["https://cwe.mitre.org/data/definitions/345.html", "https://www.zaproxy.org/docs/alerts/90003/"] },
        #{ id: "html.malicious_script", name: "Script from a known malicious domain", severity: "high", confidence: "certain",
           background: "The page loads a script from a domain known to serve malware in supply-chain attacks (for example polyfill.io after its 2024 takeover).",
           remediation: "Remove the script or replace it with a trusted, self-hosted copy.",
           cwe: [829], references: ["https://cwe.mitre.org/data/definitions/829.html", "https://www.zaproxy.org/docs/alerts/10115/"] },
        #{ id: "html.reverse_tabnabbing", name: "Reverse tabnabbing", severity: "low", confidence: "firm",
           background: "A link opens another site in a new window with rel=opener. The opened page gets window.opener and can navigate this page to a phishing copy.",
           remediation: "Use rel=\"noopener noreferrer\" on links that open other sites.",
           cwe: [1022], references: ["https://cwe.mitre.org/data/definitions/1022.html", "https://www.zaproxy.org/docs/alerts/10108/"] },
        #{ id: "html.password_cleartext", name: "Password submitted over HTTP", severity: "high", confidence: "certain",
           background: "A form with a password field is served or submitted over plain HTTP. Anyone on the network path can read the password.",
           remediation: "Serve the form over HTTPS and submit it to an https:// action.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html"] },
        #{ id: "html.form_https_to_http", name: "HTTPS form submits to HTTP", severity: "medium", confidence: "firm",
           background: "A form on an HTTPS page submits to an http:// URL. Its data travels in cleartext and can be read or altered on the network.",
           remediation: "Submit forms to https:// URLs.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html", "https://www.zaproxy.org/docs/alerts/10042/"] },
        #{ id: "html.form_no_csrf", name: "Form without anti-CSRF token", severity: "info", confidence: "tentative",
           background: "A POST form has no recognisable anti-CSRF token. If the server relies on cookies alone, another site can submit the form as the user.",
           remediation: "Add a per-session anti-CSRF token to state-changing forms, or rely on SameSite cookies plus origin checks.",
           cwe: [352], references: ["https://cwe.mitre.org/data/definitions/352.html", "https://www.zaproxy.org/docs/alerts/10202/"] },
        #{ id: "html.file_upload", name: "File upload form", severity: "info", confidence: "certain",
           background: "The page has a file upload field. Upload handlers are a common source of stored XSS, path traversal and remote code execution.",
           remediation: "Validate type and size server-side, store uploads outside the web root, and serve them with a safe Content-Type.",
           cwe: [434], references: ["https://cwe.mitre.org/data/definitions/434.html"] },
        #{ id: "html.password_get", name: "Password submitted using GET", severity: "low", confidence: "certain",
           background: "A form with a password field submits with GET, so the password lands in the URL. URLs are logged by servers and proxies, stored in history and leaked through Referer.",
           remediation: "Submit password forms with method=\"post\".",
           cwe: [598], references: ["https://cwe.mitre.org/data/definitions/598.html", "https://portswigger.net/kb/issues/00400300_password-submitted-using-get-method"] },
        #{ id: "html.password_autocomplete", name: "Password field with autocomplete enabled", severity: "info", confidence: "firm",
           background: "A password field does not disable autocomplete, so the browser may store the password and fill it in for anyone using the device. Browsers often ignore autocomplete=off on login forms, so this mainly matters for shared or kiosk machines.",
           remediation: "Set autocomplete=\"off\" (or \"new-password\" on registration and change forms) where stored passwords are a risk.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html", "https://portswigger.net/kb/issues/00500800_password-field-with-autocomplete-enabled"] },
        #{ id: "html.cross_domain_post", name: "Form posts to another domain", severity: "info", confidence: "firm",
           background: "A POST form submits to a different domain. Its data, possibly credentials or personal details, goes to a third party, and an injected or hijacked form could send it to an attacker.",
           remediation: "Confirm the target domain is trusted, and restrict form targets with CSP form-action.",
           cwe: [16], references: ["https://cwe.mitre.org/data/definitions/16.html", "https://portswigger.net/kb/issues/00400500_cross-domain-post"] },
        #{ id: "html.relative_stylesheet", name: "Path-relative style sheet import", severity: "info", confidence: "tentative",
           background: "A page without a doctype loads a stylesheet by a path-relative URL. Requesting the page with extra path segments makes the browser load the page itself as CSS in quirks mode, so reflected text can inject style rules (relative path overwrite).",
           remediation: "Add <!DOCTYPE html>, use root-relative or absolute stylesheet URLs, and send X-Content-Type-Options: nosniff.",
           cwe: [16], references: ["https://cwe.mitre.org/data/definitions/16.html", "https://portswigger.net/kb/issues/00200328_path-relative-style-sheet-import"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}
fn is_loopback(h) {
    ["localhost", "127.0.0.1", "::1"].contains(h) || h.ends_with(".localhost")
}
fn attr(tag, name) {
    let m = regex_captures_all("(?i)\\s" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+))", tag);
    if m.is_empty() { return (); }
    for i in 1..4 {
        if type_of(m[0][i]) == "string" { return m[0][i]; }
    }
    ()
}
fn str_attr(tag, name) {
    let v = attr(tag, name);
    if type_of(v) == "string" { v } else { "" }
}
fn abs_host(u, ex) {
    if u.starts_with("//") { return host_of(ex.scheme + ":" + u); }
    let l = u.to_lower();
    if l.starts_with("http://") || l.starts_with("https://") { return host_of(u); }
    ""
}
fn same_site(h, host) {
    h == host || h.ends_with("." + host) || host.ends_with("." + h)
}
fn is_malicious_host(h) {
    for d in ["polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.net", "staticfile.org", "unionadjs.com", "xhsbpza.com", "union.macoms.la", "newcrbpc.com"] {
        if h == d || h.ends_with("." + d) { return true; }
    }
    false
}
fn resources(ex) {
    let out = [];
    let https = ex.scheme == "https";
    let mixed = 0;
    let rel_css = "";
    let n = 0;
    for tag in regex_find_all(`(?i)<(?:script|link|iframe|frame|img|audio|video|source|embed|object)\b[^>]*>`, ex.resp_body) {
        n += 1;
        if n > 500 { break; }
        let name = regex_captures_all(`^<([A-Za-z]+)`, tag)[0][1].to_lower();
        let url = if name == "object" { str_attr(tag, "data") } else if name == "link" { str_attr(tag, "href") } else { str_attr(tag, "src") };
        if url == "" { continue; }
        let stylesheet = name == "link" && str_attr(tag, "rel").to_lower().contains("stylesheet");
        if name == "link" && !stylesheet { continue; }
        if stylesheet && rel_css == "" {
            let l = url.to_lower();
            if !(l.starts_with("/") || l.starts_with("http:") || l.starts_with("https:") || l.starts_with("data:") || l.starts_with("#")) { rel_css = url; }
        }
        if https && mixed < 10 && url.to_lower().starts_with("http://") {
            mixed += 1;
            let sev = if ["img", "audio", "video", "source"].contains(name) { "info" } else { "low" };
            out.push(#{ rule: "html.mixed_content", severity: sev, title: "HTTPS page loads " + name + " over HTTP", evidence: url, dedup_key: url, marker: url });
        }
        if name != "script" && !stylesheet { continue; }
        let h = abs_host(url, ex);
        if h == "" { continue; }
        if name == "script" && is_malicious_host(h) {
            out.push(#{ rule: "html.malicious_script", severity: "high", title: "Script loaded from known malicious domain " + h, evidence: url, dedup_key: h, marker: url });
        }
        if same_site(h, ex.host) || str_attr(tag, "integrity") != "" { continue; }
        if name == "script" {
            out.push(#{ rule: "html.cross_domain_script", severity: "info", title: "Script from " + h + " without integrity", evidence: url, dedup_key: h, marker: url });
        } else {
            out.push(#{ rule: "html.sri_missing", severity: "info", title: "Stylesheet from " + h + " without integrity", evidence: url, dedup_key: h, marker: url });
        }
    }
    if rel_css != "" && !regex_is_match(`(?i)^[\s\x{FEFF}]*<!doctype`, ex.resp_body.sub_string(0, 1024)) {
        out.push(#{ rule: "html.relative_stylesheet", severity: "info", title: "Path-relative stylesheet on a page without a doctype", evidence: rel_css, dedup_key: ex.url_template, marker: rel_css });
    }
    out
}
fn tabnabbing(ex) {
    let out = [];
    let n = 0;
    for tag in regex_find_all(`(?i)<(?:a|area)\b[^>]*\btarget\s*=[^>]*>`, ex.resp_body) {
        n += 1;
        if n > 200 { break; }
        let rel = regex_find_all(`\S+`, str_attr(tag, "rel").to_lower());
        if !rel.contains("opener") { continue; }
        let href = str_attr(tag, "href");
        let h = abs_host(href, ex);
        if h == "" || same_site(h, ex.host) { continue; }
        out.push(#{ rule: "html.reverse_tabnabbing", severity: "low", title: "Link to " + h + " opens with window.opener", evidence: tag.sub_string(0, 200), dedup_key: h, marker: href });
    }
    out
}
fn forms(ex) {
    let out = [];
    let n = 0;
    for form in regex_find_all(`(?is)<form\b[^>]*>.*?</form>`, ex.resp_body) {
        n += 1;
        if n > 50 { break; }
        let open = regex_find(`(?i)^<form\b[^>]*>`, form);
        let method = attr(open, "method");
        method = if type_of(method) == "string" { method.to_lower() } else { "get" };
        let action = str_attr(open, "action");
        let al = action.to_lower();
        let marker = if open.len() <= 200 { open } else { "" };
        let pw = regex_is_match(`(?i)<input\b[^>]*\btype\s*=\s*["']?password`, form);
        let plain_page = ex.scheme == "http" && !is_loopback(ex.host) && !al.starts_with("https://");
        let fired = false;
        if pw && (plain_page || al.starts_with("http://")) {
            fired = true;
            out.push(#{ rule: "html.password_cleartext", severity: "high", title: "Password form sent over HTTP", evidence: open.sub_string(0, 200), dedup_key: ex.url_template + "|" + action, marker: marker });
        }
        if !fired && ex.scheme == "https" && al.starts_with("http://") {
            out.push(#{ rule: "html.form_https_to_http", severity: "medium", title: "HTTPS form submits to " + action, evidence: open.sub_string(0, 200), dedup_key: ex.url_template + "|" + action, marker: marker });
        }
        if method == "post" && !regex_is_match(`(?is)<input\b[^>]*\b(?:name|id)\s*=\s*["']?[^"'\s>]*(?:csrf|xsrf|authenticity_token|requestverificationtoken|csrfmiddlewaretoken|__csrf_magic|_token|_wpnonce|nonce)`, form) {
            out.push(#{ rule: "html.form_no_csrf", severity: "info", title: "POST form without an anti-CSRF token", evidence: open.sub_string(0, 200), dedup_key: ex.url_template + "|" + action, marker: marker });
        }
        if pw && method == "get" {
            out.push(#{ rule: "html.password_get", severity: "low", title: "Password form submitted with GET", evidence: open.sub_string(0, 200), dedup_key: ex.url_template + "|" + action, marker: marker });
        }
        if pw && str_attr(open, "autocomplete").to_lower() != "off" {
            for tag in regex_find_all(`(?i)<input\b[^>]*\btype\s*=\s*["']?password[^>]*>`, form) {
                let ac = str_attr(tag, "autocomplete").to_lower();
                if ac == "off" || ac == "new-password" { continue; }
                let tag_marker = if tag.len() <= 200 { tag } else { "" };
                out.push(#{ rule: "html.password_autocomplete", severity: "info", title: "Password field allows autocomplete", evidence: tag.sub_string(0, 200), dedup_key: ex.url_template + "|" + action, marker: tag_marker });
                break;
            }
        }
        if method == "post" {
            let h = abs_host(action, ex);
            if h != "" && !same_site(h, ex.host) {
                out.push(#{ rule: "html.cross_domain_post", severity: "info", title: "Form posts to " + h, evidence: open.sub_string(0, 200), dedup_key: h, marker: marker });
            }
        }
    }
    out
}
fn scan(ex) {
    if !is_html(ex) || ex.resp_body == "" { return []; }
    let out = resources(ex);
    out += tabnabbing(ex);
    out += forms(ex);
    let up = regex_find(`(?i)<input\b[^>]*\btype\s*=\s*["']?file\b[^>]*>`, ex.resp_body);
    if type_of(up) == "string" {
        out.push(#{ rule: "html.file_upload", severity: "info", title: "File upload field", evidence: up, dedup_key: ex.url_template, marker: up });
    }
    out
}
