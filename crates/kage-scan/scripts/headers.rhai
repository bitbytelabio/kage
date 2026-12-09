// Security headers on HTML documents: CSP presence and strength (report-only policies, public
// script hosts, inline styles, form-action), framing, site isolation (COOP/COEP/CORP), HSTS,
// nosniff, Permissions-Policy, Referrer-Policy, and pages served over plain HTTP.
fn rules() {
    [
        #{ id: "headers.no_csp", name: "Content Security Policy not set", severity: "info", confidence: "certain",
           background: "An HTML page is served without a Content-Security-Policy header. A policy limits what injected script can load and run, reducing the impact of XSS.",
           remediation: "Send a restrictive Content-Security-Policy on HTML responses.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html"] },
        #{ id: "headers.csp_weak", name: "Weak Content Security Policy", severity: "medium", confidence: "certain",
           background: "The page's Content-Security-Policy allows inline script, eval, or scripts from any host or scheme. Injected script then runs despite the policy, so it gives little protection against XSS.",
           remediation: "Restrict script-src to specific origins, use nonces or hashes instead of 'unsafe-inline', and drop 'unsafe-eval'.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html", "https://www.zaproxy.org/docs/alerts/10055/"] },
        #{ id: "headers.clickjacking", name: "Missing anti-clickjacking protection", severity: "low", confidence: "firm",
           background: "The page can be framed by any site because it sends neither a valid X-Frame-Options header nor a CSP frame-ancestors directive. An attacker can overlay it to trick users into clicking.",
           remediation: "Send Content-Security-Policy: frame-ancestors 'self' (or 'none'), or X-Frame-Options: DENY or SAMEORIGIN.",
           cwe: [1021], references: ["https://cwe.mitre.org/data/definitions/1021.html", "https://www.zaproxy.org/docs/alerts/10020/"] },
        #{ id: "headers.hsts", name: "Strict-Transport-Security not enforced", severity: "low", confidence: "certain",
           background: "An HTTPS page lacks a valid Strict-Transport-Security header. Browsers may then reach the site over plain HTTP, where a network attacker can strip TLS.",
           remediation: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html", "https://www.zaproxy.org/docs/alerts/10035/"] },
        #{ id: "headers.no_xcto", name: "X-Content-Type-Options header missing", severity: "low", confidence: "certain",
           background: "The page is served without X-Content-Type-Options: nosniff. Browsers may then sniff content into an executable type, turning uploaded or reflected data into script.",
           remediation: "Send X-Content-Type-Options: nosniff on all responses.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html", "https://www.zaproxy.org/docs/alerts/10021/"] },
        #{ id: "headers.no_permissions_policy", name: "Permissions-Policy header not set", severity: "info", confidence: "certain",
           background: "The page does not restrict powerful browser features such as camera, microphone or geolocation. Injected or framed content can then request them.",
           remediation: "Send a Permissions-Policy header that disables the features the page does not use.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html", "https://www.zaproxy.org/docs/alerts/10063/"] },
        #{ id: "headers.referrer_policy_unsafe", name: "Unsafe Referrer-Policy", severity: "info", confidence: "certain",
           background: "The page's referrer policy sends the full URL, including path and query, to other origins. Tokens or personal data in URLs then leak to third parties.",
           remediation: "Use Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "tls.unencrypted", name: "Unencrypted HTTP", severity: "low", confidence: "certain",
           background: "A page is served over plain HTTP. Anyone on the network path can read and modify it, including credentials and session cookies.",
           remediation: "Serve the site only over HTTPS and redirect HTTP to HTTPS.",
           cwe: [319], references: ["https://cwe.mitre.org/data/definitions/319.html"] },
        #{ id: "headers.site_isolation", name: "Site isolation headers missing", severity: "info", confidence: "firm",
           background: "A document lacks Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy or Cross-Origin-Resource-Policy, so it is not process-isolated from cross-origin pages and is more exposed to Spectre-style side channels and cross-window attacks.",
           remediation: "Send Cross-Origin-Opener-Policy: same-origin, Cross-Origin-Embedder-Policy: require-corp (or credentialless) and Cross-Origin-Resource-Policy: same-origin where compatible.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html", "https://www.zaproxy.org/docs/alerts/90004/"] },
        #{ id: "headers.csp_report_only", name: "Content-Security-Policy not enforced (report-only)", severity: "info", confidence: "certain",
           background: "The page sends only Content-Security-Policy-Report-Only. Browsers report violations of that policy but do not block anything, so it gives no protection against XSS.",
           remediation: "Once the reports are clean, send the policy as Content-Security-Policy.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html", "https://portswigger.net/kb/issues/00200509_content-security-policy-not-enforced"] },
        #{ id: "headers.csp_style_inline", name: "CSP allows inline styles", severity: "info", confidence: "firm",
           background: "The page's Content-Security-Policy allows 'unsafe-inline' styles. Injected CSS can then restyle the page for UI redressing or exfiltrate data such as CSRF tokens through attribute selectors.",
           remediation: "Drop 'unsafe-inline' from style-src and use nonces or hashes for the inline styles the page needs.",
           cwe: [116], references: ["https://cwe.mitre.org/data/definitions/116.html", "https://portswigger.net/kb/issues/00200505_content-security-policy-allows-untrusted-style-execution"] },
        #{ id: "headers.csp_no_form_action", name: "CSP does not restrict form targets", severity: "info", confidence: "firm",
           background: "The page's Content-Security-Policy has no form-action directive, and default-src does not cover form submissions. Injected markup can then add or retarget a form that sends user input to an attacker's site.",
           remediation: "Add form-action 'self' (or the specific origins forms submit to) to the policy.",
           cwe: [116], references: ["https://cwe.mitre.org/data/definitions/116.html", "https://portswigger.net/kb/issues/00200508_content-security-policy-allows-form-hijacking"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}
fn is_document(ex) {
    is_html(ex) && ex.status >= 200 && !(ex.status >= 300 && ex.status < 400)
}
fn is_loopback(h) {
    ["localhost", "127.0.0.1", "::1"].contains(h) || h.ends_with(".localhost")
}
fn join(a, sep) {
    let s = "";
    for x in a { if s != "" { s += sep; } s += x; }
    s
}
fn head_of_body(ex, n) {
    ex.resp_body.sub_string(0, n)
}
// A CSP source on a host where anyone can publish scripts (public CDNs, cloud hosting).
fn is_public_script_host(s) {
    let t = s;
    if t.starts_with("https://") { t = t.sub_string(8); } else if t.starts_with("http://") { t = t.sub_string(7); }
    let i = t.index_of("/");
    if i >= 0 { t = t.sub_string(0, i); }
    i = t.index_of(":");
    if i >= 0 { t = t.sub_string(0, i); }
    if t.starts_with("*.") { t = t.sub_string(2); }
    if t == "" { return false; }
    for b in ["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "googleapis.com", "google.com", "gstatic.com", "raw.githubusercontent.com", "github.io", "cloudfront.net", "amazonaws.com", "herokuapp.com", "firebaseapp.com", "appspot.com", "azurewebsites.net", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "code.jquery.com", "rawgit.com", "blob.core.windows.net"] {
        if t == b || t.ends_with("." + b) { return true; }
    }
    false
}
// Directive name -> array of lowercase sources.
fn parse_csp(p) {
    let d = #{};
    for part in p.split(";") {
        let t = part;
        t.trim();
        let toks = regex_find_all(`\S+`, t);
        if toks.is_empty() { continue; }
        let name = toks[0].to_lower();
        if d.contains(name) { continue; }
        let srcs = [];
        for i in 1..toks.len() { srcs.push(toks[i].to_lower()); }
        d[name] = srcs;
    }
    d
}
// Weaknesses of one policy; a policy without script-src/default-src is only weak when no
// policy has one (browsers enforce every policy).
fn csp_weaknesses(p, any_script_policy) {
    let d = parse_csp(p);
    let src = ();
    if d.contains("script-src") { src = d["script-src"]; } else if d.contains("default-src") { src = d["default-src"]; }
    if type_of(src) == "()" { return if any_script_policy { [] } else { ["no script-src or default-src"] }; }
    let w = [];
    let strong = false;
    let sd = src.contains("'strict-dynamic'");
    for s in src {
        if s.starts_with("'nonce-") || s.starts_with("'sha256-") || s.starts_with("'sha384-") || s.starts_with("'sha512-") { strong = true; }
    }
    if sd { strong = true; }
    if src.contains("'unsafe-inline'") && !strong { w.push("'unsafe-inline' in script-src"); }
    if src.contains("'unsafe-eval'") { w.push("'unsafe-eval' in script-src"); }
    if !sd {
        for s in src {
            if ["*", "http:", "https:", "data:"].contains(s) { w.push("wildcard or scheme source in script-src"); break; }
        }
        for s in src {
            if is_public_script_host(s) { w.push("script-src allows public host " + s); break; }
        }
    }
    w
}
fn scan(ex) {
    let out = [];
    let header_csp = header_values(ex.resp_head, "Content-Security-Policy");
    let policies = [];
    for p in header_csp { policies.push(p); }
    let html = is_html(ex);
    if html {
        for c in regex_captures_all(`(?i)<meta[^>]+http-equiv\s*=\s*["']?content-security-policy["']?[^>]*content\s*=\s*(?:"([^"]*)"|'([^']*)')`, head_of_body(ex, 4096)) {
            policies.push(if type_of(c[1]) == "string" { c[1] } else { c[2] });
        }
    }
    if ex.status == 200 && ex.content_type.to_lower().contains("text/html") && policies.is_empty() {
        let ro = header(ex.resp_head, "Content-Security-Policy-Report-Only");
        if type_of(ro) == "string" {
            out.push(#{ rule: "headers.csp_report_only", severity: "info", title: "Content-Security-Policy is report-only", evidence: "Content-Security-Policy-Report-Only: " + ro, dedup_key: "", marker: "Content-Security-Policy-Report-Only" });
        } else {
            out.push(#{ rule: "headers.no_csp", severity: "info", title: "HTML served without a Content-Security-Policy", evidence: ex.url, dedup_key: "" });
        }
    }
    if !html { return out; }
    let any_script_policy = false;
    for p in policies {
        let d = parse_csp(p);
        if d.contains("script-src") || d.contains("default-src") { any_script_policy = true; }
    }
    for p in policies {
        let w = csp_weaknesses(p, any_script_policy);
        if w.is_empty() { continue; }
        let sev = if w.contains("'unsafe-inline' in script-src") || w.contains("wildcard or scheme source in script-src") { "medium" } else { "low" };
        let marker = if p.len() <= 200 { p } else { "" };
        out.push(#{ rule: "headers.csp_weak", severity: sev, title: "Weak Content-Security-Policy: " + w[0], evidence: join(w, "; "), dedup_key: p, marker: marker });
    }
    if !policies.is_empty() {
        let form_action = false;
        let style_done = false;
        for p in policies {
            let d = parse_csp(p);
            if d.contains("form-action") { form_action = true; }
            if style_done { continue; }
            let st = ();
            if d.contains("style-src") { st = d["style-src"]; } else if d.contains("default-src") { st = d["default-src"]; }
            if type_of(st) == "()" || !st.contains("'unsafe-inline'") { continue; }
            let strong = false;
            for s in st {
                if s.starts_with("'nonce-") || s.starts_with("'sha256-") || s.starts_with("'sha384-") || s.starts_with("'sha512-") { strong = true; }
            }
            if !strong {
                style_done = true;
                out.push(#{ rule: "headers.csp_style_inline", severity: "info", title: "CSP allows inline styles ('unsafe-inline' in style-src)", evidence: p.sub_string(0, 200), dedup_key: "" });
            }
        }
        if !form_action {
            out.push(#{ rule: "headers.csp_no_form_action", severity: "info", title: "CSP has no form-action directive", evidence: policies[0].sub_string(0, 200), dedup_key: "" });
        }
    }
    if !is_document(ex) { return out; }
    let ok2xx = ex.status >= 200 && ex.status < 300;
    if ok2xx {
        let framed_by_csp = false;
        for p in header_csp {
            if parse_csp(p).contains("frame-ancestors") { framed_by_csp = true; }
        }
        if !framed_by_csp {
            let xfo = header_values(ex.resp_head, "X-Frame-Options");
            if xfo.is_empty() {
                out.push(#{ rule: "headers.clickjacking", severity: "low", title: "Response can be framed (no X-Frame-Options or frame-ancestors)", evidence: ex.url, dedup_key: "missing" });
            } else if xfo.len() > 1 {
                out.push(#{ rule: "headers.clickjacking", severity: "low", title: "Multiple X-Frame-Options headers", evidence: "X-Frame-Options: " + join(xfo, ", "), dedup_key: "multiple", marker: "X-Frame-Options" });
            } else {
                let v = xfo[0];
                let t = v;
                t.trim();
                let t = t.to_lower();
                if t != "deny" && t != "sameorigin" {
                    out.push(#{ rule: "headers.clickjacking", severity: "low", title: "X-Frame-Options value " + v + " is not enforced", evidence: "X-Frame-Options: " + v, dedup_key: "invalid", marker: v });
                }
            }
        }
        for s in [
            #{ h: "Cross-Origin-Opener-Policy", ok: ["same-origin", "same-origin-allow-popups", "noopener-allow-popups"] },
            #{ h: "Cross-Origin-Embedder-Policy", ok: ["require-corp", "credentialless"] },
            #{ h: "Cross-Origin-Resource-Policy", ok: ["same-origin", "same-site", "cross-origin"] },
        ] {
            let v = header(ex.resp_head, s.h);
            if type_of(v) != "string" {
                out.push(#{ rule: "headers.site_isolation", severity: "info", title: s.h + " missing", evidence: ex.url, dedup_key: s.h.to_lower() });
                continue;
            }
            let t = v.split(";")[0];
            t.trim();
            if !s.ok.contains(t.to_lower()) {
                out.push(#{ rule: "headers.site_isolation", severity: "info", title: s.h + " is " + v, evidence: s.h + ": " + v, dedup_key: s.h.to_lower(), marker: v });
            }
        }
    }
    if ex.scheme == "https" && !is_loopback(ex.host) {
        let sts = header_values(ex.resp_head, "Strict-Transport-Security");
        if sts.is_empty() {
            out.push(#{ rule: "headers.hsts", severity: "low", title: "Strict-Transport-Security not enforced", evidence: ex.url, dedup_key: "missing" });
        } else {
            let v = sts[0];
            let m = regex_captures_all(`(?i)max-age\s*=\s*"?([0-9]+)`, v);
            if m.is_empty() {
                out.push(#{ rule: "headers.hsts", severity: "low", title: "HSTS header without a valid max-age", evidence: "Strict-Transport-Security: " + v, dedup_key: "invalid", marker: v });
            } else if regex_is_match(`^0+$`, m[0][1]) {
                out.push(#{ rule: "headers.hsts", severity: "low", title: "HSTS max-age=0 disables HSTS", evidence: "Strict-Transport-Security: " + v, dedup_key: "zero", marker: v });
            }
            if sts.len() > 1 {
                out.push(#{ rule: "headers.hsts", severity: "low", title: "Multiple HSTS headers", evidence: sts.len().to_string() + " Strict-Transport-Security headers", dedup_key: "multiple", marker: "Strict-Transport-Security" });
            }
        }
    }
    let xcto = header(ex.resp_head, "X-Content-Type-Options");
    let xv = if type_of(xcto) == "string" { xcto } else { "" };
    xv.trim();
    if xv.to_lower() != "nosniff" {
        let title = if type_of(xcto) == "string" { "X-Content-Type-Options is not nosniff" } else { "X-Content-Type-Options header missing" };
        out.push(#{ rule: "headers.no_xcto", severity: "low", title: title, evidence: ex.url, dedup_key: "" });
    }
    if ok2xx && type_of(header(ex.resp_head, "Permissions-Policy")) != "string" && type_of(header(ex.resp_head, "Feature-Policy")) != "string" {
        out.push(#{ rule: "headers.no_permissions_policy", severity: "info", title: "Permissions-Policy header not set", evidence: ex.url, dedup_key: "" });
    }
    let rp = "";
    let rp_values = header_values(ex.resp_head, "Referrer-Policy");
    if !rp_values.is_empty() {
        let toks = rp_values[rp_values.len() - 1].split(",");
        rp = toks[toks.len() - 1];
    } else {
        let m = regex_captures_all(`(?i)<meta[^>]+name\s*=\s*["']?referrer["']?[^>]*content\s*=\s*["']?([a-z-]+)`, head_of_body(ex, 4096));
        if !m.is_empty() { rp = m[0][1]; }
    }
    rp.trim();
    rp = rp.to_lower();
    if rp == "unsafe-url" || rp == "no-referrer-when-downgrade" {
        out.push(#{ rule: "headers.referrer_policy_unsafe", severity: "info", title: "Referrer-Policy " + rp + " leaks full URLs", evidence: "Referrer-Policy: " + rp, dedup_key: rp, marker: rp });
    }
    if ex.scheme == "http" && !is_loopback(ex.host) {
        out.push(#{ rule: "tls.unencrypted", severity: "low", title: "Page served over unencrypted HTTP", evidence: ex.url, dedup_key: "" });
    }
    out
}
