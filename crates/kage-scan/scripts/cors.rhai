// CORS: the null origin with credentials, a reflected foreign origin, wildcards, and plain-HTTP
// origins trusted with credentials.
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
    ]
}
fn scan(ex) {
    let out = [];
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
