// GraphQL (CWE-200, CWE-352): introspection and field suggestions are open, and queries are
// accepted over GET and as a simple form POST (no preflight, so CSRF-able).

fn is_graphql(ex) {
    if regex_is_match("(?i)graphql|graphiql|/gql(?:/|$)", kg_path(ex)) {
        return true;
    }
    let body = history.request(ex.id).body;
    body.contains("\"query\"")
}

fn remediation() {
    "Disable introspection and field suggestions in production, require POST with application/json, and require authentication on the endpoint."
}

fn check(ex) {
    let found = [];
    if !is_graphql(ex) {
        return found;
    }
    let ep = kg_path(ex);
    let r = scan.probe(ex.id, "", "", #{method: "POST", path: ep, body: "{\"query\":\"query{__schema{queryType{name}}}\"}", content_type: "application/json"});
    if r.body.contains("\"__schema\"") && r.body.contains("queryType") {
        found.push(kg_req_issue("graphql-introspection", "GraphQL introspection enabled", "medium", "certain", r,
            kg_around(r.body, "queryType"),
            "The endpoint answers an introspection query, so the whole schema (types, fields, mutations) is readable.",
            "200", remediation()));
    }
    let s = scan.probe(ex.id, "", "", #{method: "POST", path: ep, body: "{\"query\":\"query{__schem}\"}", content_type: "application/json"});
    if regex_is_match("(?i)did you mean", s.body) {
        found.push(kg_req_issue("graphql-suggestions", "GraphQL field suggestions enabled", "low", "certain", s,
            kg_around(s.body, "did you mean"),
            "The endpoint suggests close field names for an invalid query, which lets anyone enumerate the schema without introspection.",
            "200", remediation()));
    }
    let typename = "(?i)\"__typename\"\\s*:\\s*\"";
    let g = scan.probe(ex.id, "", "", #{method: "GET", path: ep + "?query=%7B__typename%7D", body: "", del_header: ["Content-Type"]});
    if regex_is_match(typename, g.body) {
        found.push(kg_req_issue("graphql-get", "GraphQL query executed over GET", "low", "firm", g,
            kg_around(g.body, "__typename"),
            "A query in the URL was executed, so links, prefetchers and image tags can trigger queries (with cookies attached for a GET).",
            "352", remediation()));
    }
    let f = scan.probe(ex.id, "", "", #{method: "POST", path: ep, body: "query=%7B__typename%7D", content_type: "application/x-www-form-urlencoded"});
    if regex_is_match(typename, f.body) {
        found.push(kg_req_issue("graphql-csrf", "GraphQL query accepted as a form POST", "medium", "firm", f,
            "query=%7B__typename%7D → " + kg_around(f.body, "__typename"),
            "A urlencoded query was executed, and that is a simple request no browser preflights: any site can run queries with the victim's cookies.",
            "352", remediation()));
    }
    found
}
