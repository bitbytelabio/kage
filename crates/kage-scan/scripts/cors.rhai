// CORS: the null origin with credentials, or a reflected foreign origin.
fn scan(ex) {
    let acao = header(ex.resp_head, "Access-Control-Allow-Origin");
    if type_of(acao) != "string" { return []; }
    let acac = header(ex.resp_head, "Access-Control-Allow-Credentials");
    let credentials = type_of(acac) == "string" && acac.to_lower() == "true";
    if acao == "null" && credentials {
        return [#{ rule: "cors.null_origin", severity: "medium", title: "CORS allows the null origin with credentials", evidence: "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true", dedup_key: ex.url_template }];
    }
    let origin = header(ex.req_head, "Origin");
    if type_of(origin) != "string" || origin != acao || origin == "null" { return []; }
    let o = host_of(origin);
    if o == "" || ex.host == "" || o == ex.host { return []; }
    let sev = if credentials { "high" } else { "low" };
    let title = if credentials { "CORS reflects a foreign origin with credentials" } else { "CORS reflects a foreign origin" };
    [#{ rule: "cors.reflected_origin", severity: sev, title: title, evidence: "Origin: " + origin + " -> Access-Control-Allow-Origin: " + acao, dedup_key: ex.url_template }]
}
