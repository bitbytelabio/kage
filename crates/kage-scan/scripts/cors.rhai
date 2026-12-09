// CORS: the null origin with credentials, a reflected foreign origin, wildcards, plain-HTTP
// origins trusted with credentials, and Flash/Silverlight cross-domain policy files open to any
// domain.
fn rules() {
    [
        #{ id: "cors.null_origin", name: "CORS: null origin trusted with credentials", severity: "medium", confidence: "certain",
           background: "The response allows the null origin with credentials. Sandboxed iframes and local files send Origin: null, so any site can read authenticated responses.",
           remediation: "Never allow the null origin; allow-list the trusted origins explicitly.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html"] },
        #{ id: "cors.reflected_origin", name: "CORS: arbitrary origin trusted", severity: "high", confidence: "certain",
           background: "The response echoes a foreign Origin in Access-Control-Allow-Origin. With credentials, any site can read the user's authenticated responses.",
           remediation: "Allow-list trusted origins; never reflect Origin with credentials.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html"] },
        #{ id: "cors.wildcard_credentials", name: "CORS: wildcard origin with credentials", severity: "info", confidence: "firm",
           background: "The response sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers refuse this combination, which suggests a CORS policy that is misconfigured and may be loosened elsewhere.",
           remediation: "Allow-list explicit origins when credentials are needed, and never combine them with the wildcard.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html"] },
        #{ id: "cors.wildcard", name: "CORS: any origin allowed", severity: "info", confidence: "tentative",
           background: "A data response allows every origin to read it. If it contains anything not meant to be public, or relies on network position for access control, any site can read it.",
           remediation: "Allow-list the origins that need access, or confirm the data is public.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html", "https://www.zaproxy.org/docs/alerts/10098/"] },
        #{ id: "cors.unencrypted_origin", name: "CORS: plain-HTTP origin trusted with credentials", severity: "low", confidence: "firm",
           background: "An HTTPS response trusts an http:// origin with credentials. A network attacker who controls that plain-HTTP origin can read authenticated HTTPS responses.",
           remediation: "Trust only https:// origins for credentialed CORS.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html"] },
        #{ id: "cors.crossdomain_policy", name: "Cross-domain policy file allows any domain", severity: "medium", confidence: "certain",
           background: "crossdomain.xml (Flash) or clientaccesspolicy.xml (Silverlight) grants every domain access. Clients that honour these files, such as legacy plugins and some native or desktop apps, let any site read authenticated responses from this host.",
           remediation: "Remove the policy file, or list only trusted domains in it.",
           cwe: [942], references: ["https://cwe.mitre.org/data/definitions/942.html", "https://portswigger.net/kb/issues/00200400_flash-cross-domain-policy", "https://portswigger.net/kb/issues/00200500_silverlight-cross-domain-policy"] },
    ]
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
fn crossdomain(ex) {
    if ex.status != 200 { return []; }
    let path = path_of(ex.url);
    let m = ();
    let title = "";
    let key = "";
    if path.ends_with("/crossdomain.xml") {
        m = regex_find(`(?i)<allow-access-from\b[^>]*\bdomain\s*=\s*["']\*["']`, ex.resp_body);
        title = "Flash cross-domain policy allows any domain";
        key = "crossdomain.xml";
    } else if path.ends_with("/clientaccesspolicy.xml") {
        m = regex_find(`(?i)<domain\b[^>]*\buri\s*=\s*["']\*["']`, ex.resp_body);
        title = "Silverlight cross-domain policy allows any domain";
        key = "clientaccesspolicy.xml";
    }
    if type_of(m) != "string" { return []; }
    [#{ rule: "cors.crossdomain_policy", severity: "medium", title: title, evidence: m, dedup_key: key, marker: m }]
}
fn scan(ex) {
    let out = crossdomain(ex);
    let acao = header(ex.resp_head, "Access-Control-Allow-Origin");
    if type_of(acao) != "string" { return out; }
    let acac = header(ex.resp_head, "Access-Control-Allow-Credentials");
    let credentials = type_of(acac) == "string" && acac.to_lower() == "true";
    if acao == "null" && credentials {
        out.push(#{ rule: "cors.null_origin", severity: "medium", title: "CORS allows the null origin with credentials", evidence: "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true", dedup_key: ex.url_template, marker: "Access-Control-Allow-Origin: null" });
    }
    if acao == "*" {
        if credentials {
            out.push(#{ rule: "cors.wildcard_credentials", severity: "info", title: "CORS wildcard origin combined with credentials", evidence: "Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true", dedup_key: "" });
        } else {
            let ct = ex.content_type.to_lower();
            let static_type = false;
            for k in ["javascript", "css", "font", "image"] {
                if ct.contains(k) { static_type = true; }
            }
            if !static_type {
                out.push(#{ rule: "cors.wildcard", severity: "info", title: "CORS allows any origin", evidence: "Access-Control-Allow-Origin: *", dedup_key: "" });
            }
        }
    }
    if ex.scheme == "https" && credentials && acao.to_lower().starts_with("http://") {
        out.push(#{ rule: "cors.unencrypted_origin", severity: "low", title: "CORS trusts plain-HTTP origin " + acao + " with credentials", evidence: "Access-Control-Allow-Origin: " + acao + "; Access-Control-Allow-Credentials: true", dedup_key: acao, marker: acao });
    }
    let origin = header(ex.req_head, "Origin");
    if type_of(origin) != "string" || origin != acao || origin == "null" { return out; }
    let req_orig = origin_of(origin);
    let tgt_orig = origin_of(ex.url);
    if req_orig == "" || tgt_orig == "" || req_orig == tgt_orig { return out; }
    let sev = if credentials { "high" } else { "low" };
    let title = if credentials { "CORS reflects a foreign origin with credentials" } else { "CORS reflects a foreign origin" };
    out.push(#{ rule: "cors.reflected_origin", severity: sev, title: title, evidence: "Origin: " + origin + " -> Access-Control-Allow-Origin: " + acao, dedup_key: ex.url_template, marker: acao });
    out
}
