// CORS: the null origin with credentials, or a reflected foreign origin.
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
    ]
}
fn scan(ex) {
    let acao = header(ex.resp_head, "Access-Control-Allow-Origin");
    if type_of(acao) != "string" { return []; }
    let acac = header(ex.resp_head, "Access-Control-Allow-Credentials");
    let credentials = type_of(acac) == "string" && acac.to_lower() == "true";
    if acao == "null" && credentials {
        return [#{ rule: "cors.null_origin", severity: "medium", title: "CORS allows the null origin with credentials", evidence: "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true", dedup_key: ex.url_template, marker: "Access-Control-Allow-Origin: null" }];
    }
    let origin = header(ex.req_head, "Origin");
    if type_of(origin) != "string" || origin != acao || origin == "null" { return []; }
    let req_orig = origin_of(origin);
    let tgt_orig = origin_of(ex.url);
    if req_orig == "" || tgt_orig == "" || req_orig == tgt_orig { return []; }
    let sev = if credentials { "high" } else { "low" };
    let title = if credentials { "CORS reflects a foreign origin with credentials" } else { "CORS reflects a foreign origin" };
    [#{ rule: "cors.reflected_origin", severity: sev, title: title, evidence: "Origin: " + origin + " -> Access-Control-Allow-Origin: " + acao, dedup_key: ex.url_template, marker: acao }]
}
