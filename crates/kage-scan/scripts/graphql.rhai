// GraphQL: introspection answered, field suggestions, and queries accepted over GET.
fn rules() {
    [
        #{ id: "graphql.introspection", name: "GraphQL introspection enabled", severity: "medium", confidence: "certain",
           background: "The GraphQL endpoint answers introspection queries, handing out its full schema, including internal or unused operations worth attacking.",
           remediation: "Disable introspection in production.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "graphql.suggestions", name: "GraphQL field suggestions enabled", severity: "low", confidence: "certain",
           background: "The GraphQL endpoint answers unknown fields with \"Did you mean\" suggestions. Attackers can rebuild the schema from them even with introspection disabled.",
           remediation: "Disable field suggestions in production error messages.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "graphql.get_query", name: "GraphQL query accepted over GET", severity: "low", confidence: "firm",
           background: "The GraphQL endpoint executes queries sent in a GET query string. If mutations are also accepted over GET, or the endpoint relies on cookies, cross-site requests can trigger them (CSRF).",
           remediation: "Accept GraphQL operations only as POST with Content-Type: application/json, or allow only queries over GET.",
           cwe: [352], references: ["https://cwe.mitre.org/data/definitions/352.html"] },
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
fn query_of(url) {
    let u = url;
    let i = u.index_of("#");
    if i >= 0 { u = u.sub_string(0, i); }
    let q = u.index_of("?");
    if q < 0 { "" } else { u.sub_string(q + 1) }
}
fn is_graphql(ex) {
    path_of(ex.url).contains("graphql") || ex.req_body.contains("\"query\"")
}
fn scan(ex) {
    let out = [];
    if (ex.req_body.contains("__schema") || ex.url.contains("__schema")) && ex.resp_body.contains("\"__schema\"") {
        out.push(#{ rule: "graphql.introspection", severity: "medium", title: "GraphQL introspection is enabled", evidence: ex.method + " " + ex.url, dedup_key: ex.url_template, marker: "__schema" });
    }
    if is_graphql(ex) {
        let m = regex_find(`Did you mean \\?"[_A-Za-z][_0-9A-Za-z]*\\?"`, ex.resp_body);
        if type_of(m) == "string" {
            out.push(#{ rule: "graphql.suggestions", severity: "low", title: "GraphQL suggests field names", evidence: m, dedup_key: ex.url_template, marker: m });
        }
    }
    if ex.method == "GET" {
        let qs = query_parse(query_of(ex.url));
        if qs.contains("query") && qs["query"][0].contains("{") {
            let b = ex.resp_body;
            b.trim();
            if b.starts_with("{\"data\"") {
                out.push(#{ rule: "graphql.get_query", severity: "low", title: "GraphQL query executed over GET", evidence: "GET " + ex.url_template + "?query=…", dedup_key: ex.url_template, marker: "query=", marker_part: "request" });
            }
        }
    }
    out
}
