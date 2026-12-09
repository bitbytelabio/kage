// Version banners and debug headers: Server, X-Powered-By, ASP.NET versions, backend names,
// debug tokens, versions in error pages, Heartbleed-era OpenSSL, and TRACE/TRACK/CONNECT.
fn rules() {
    [
        #{ id: "banner.server_version", name: "Server version disclosed", severity: "low", confidence: "certain",
           background: "The Server header names the server software and its version. Attackers use it to pick known exploits for that exact version.",
           remediation: "Configure the server to omit the version from the Server header.",
           cwe: [497], references: ["https://cwe.mitre.org/data/definitions/497.html", "https://www.zaproxy.org/docs/alerts/10036/"] },
        #{ id: "banner.x_powered_by", name: "X-Powered-By version disclosed", severity: "low", confidence: "certain",
           background: "The X-Powered-By header names the framework and its version. Attackers use it to pick known exploits for that version.",
           remediation: "Remove the X-Powered-By header.",
           cwe: [497], references: ["https://cwe.mitre.org/data/definitions/497.html", "https://www.zaproxy.org/docs/alerts/10037/"] },
        #{ id: "banner.aspnet_version", name: "ASP.NET version disclosed", severity: "low", confidence: "certain",
           background: "The response sends X-AspNet-Version or X-AspNetMvc-Version, revealing the exact framework version to target.",
           remediation: "Disable the version headers (enableVersionHeader=false, MvcHandler.DisableMvcResponseHeader).",
           cwe: [933], references: ["https://cwe.mitre.org/data/definitions/933.html", "https://www.zaproxy.org/docs/alerts/10061/"] },
        #{ id: "banner.backend_server", name: "Backend server name disclosed", severity: "low", confidence: "certain",
           background: "The X-Backend-Server header names an internal host behind the proxy, mapping the internal infrastructure.",
           remediation: "Strip X-Backend-Server at the proxy.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html", "https://www.zaproxy.org/docs/alerts/10039/"] },
        #{ id: "banner.debug_header", name: "Debug header present", severity: "medium", confidence: "certain",
           background: "The response carries a debug header (ChromeLogger data or a Symfony profiler token). It exposes server-side logs, queries or a profiler with request details.",
           remediation: "Disable debug tooling and the profiler in production.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html", "https://www.zaproxy.org/docs/alerts/10052/", "https://www.zaproxy.org/docs/alerts/10056/"] },
        #{ id: "banner.in_page", name: "Server version in error page", severity: "low", confidence: "certain",
           background: "An error page names the server software and its version. Attackers use it to pick known exploits for that version.",
           remediation: "Use custom error pages that do not name the server or its version.",
           cwe: [497], references: ["https://cwe.mitre.org/data/definitions/497.html", "https://www.zaproxy.org/docs/alerts/10009/"] },
        #{ id: "banner.heartbleed", name: "OpenSSL version vulnerable to Heartbleed", severity: "high", confidence: "tentative",
           background: "The Server header reports OpenSSL 1.0.1 to 1.0.1f, which is vulnerable to Heartbleed (CVE-2014-0160): remote reads of server memory, including private keys.",
           remediation: "Upgrade OpenSSL, then revoke and reissue the certificates and keys.",
           cwe: [119], references: ["https://cwe.mitre.org/data/definitions/119.html", "https://www.zaproxy.org/docs/alerts/10034/"] },
        #{ id: "banner.dangerous_methods", name: "Dangerous HTTP methods allowed", severity: "low", confidence: "firm",
           background: "The server advertises TRACE, TRACK or CONNECT. TRACE echoes requests, including cookies and auth headers (cross-site tracing); CONNECT can turn the server into a proxy.",
           remediation: "Disable TRACE, TRACK and CONNECT on the web server.",
           cwe: [749], references: ["https://cwe.mitre.org/data/definitions/749.html"] },
    ]
}
fn scan(ex) {
    let out = [];
    let head = ex.resp_head;
    for v in header_values(head, "Server") {
        if regex_is_match(`[0-9]`, v) {
            out.push(#{ rule: "banner.server_version", severity: "low", title: "Server version disclosed: " + v, evidence: "Server: " + v, dedup_key: v, marker: v });
        }
        if regex_is_match(`(?i)OpenSSL/1\.0\.1[a-f]?(?:[^0-9a-z]|$)`, v) {
            out.push(#{ rule: "banner.heartbleed", severity: "high", title: "Server reports an OpenSSL version vulnerable to Heartbleed", evidence: "Server: " + v, dedup_key: v, marker: v });
        }
    }
    for v in header_values(head, "X-Powered-By") {
        if regex_is_match(`[0-9]`, v) {
            out.push(#{ rule: "banner.x_powered_by", severity: "low", title: "X-Powered-By discloses " + v, evidence: "X-Powered-By: " + v, dedup_key: v, marker: v });
        }
    }
    for h in ["X-AspNet-Version", "X-AspNetMvc-Version"] {
        let v = header(head, h);
        if type_of(v) == "string" {
            out.push(#{ rule: "banner.aspnet_version", severity: "low", title: h + " discloses " + v, evidence: h + ": " + v, dedup_key: h, marker: v });
        }
    }
    let backend = header(head, "X-Backend-Server");
    if type_of(backend) == "string" {
        out.push(#{ rule: "banner.backend_server", severity: "low", title: "Backend server " + backend + " disclosed", evidence: "X-Backend-Server: " + backend, dedup_key: backend, marker: backend });
    }
    for d in [#{ h: "X-ChromeLogger-Data", sev: "medium" }, #{ h: "X-ChromePhp-Data", sev: "medium" }, #{ h: "X-Debug-Token", sev: "low" }, #{ h: "X-Debug-Token-Link", sev: "low" }] {
        let v = header(head, d.h);
        if type_of(v) == "string" {
            out.push(#{ rule: "banner.debug_header", severity: d.sev, title: "Debug header " + d.h + " present", evidence: d.h + ": " + v.sub_string(0, 120), dedup_key: d.h, marker: d.h });
        }
    }
    if ex.status >= 400 {
        let m = regex_find(`(?i)\b(?:Apache|Apache-Coyote|Tomcat|Jetty|nginx|openresty|squid|lighttpd|Microsoft-IIS|LiteSpeed|Kestrel|Werkzeug|gunicorn)/[0-9]+(?:\.[0-9]+)+`, ex.resp_body);
        if type_of(m) == "string" {
            out.push(#{ rule: "banner.in_page", severity: "low", title: "Error page discloses " + m, evidence: m, dedup_key: m, marker: m });
        }
    }
    for h in ["Allow", "Access-Control-Allow-Methods"] {
        let found = [];
        for v in header_values(head, h) {
            for m in v.split(",") {
                let t = m;
                t.trim();
                t = t.to_upper();
                if ["TRACE", "TRACK", "CONNECT"].contains(t) && !found.contains(t) { found.push(t); }
            }
        }
        if !found.is_empty() {
            let list = "";
            for f in found { if list != "" { list += ", "; } list += f; }
            out.push(#{ rule: "banner.dangerous_methods", severity: "low", title: h + " advertises " + list, evidence: h + ": " + list, dedup_key: h + ":" + list, marker: found[0] });
        }
    }
    out
}
