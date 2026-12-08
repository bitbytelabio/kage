// GraphQL introspection answered.
fn scan(ex) {
    if ex.req_body.contains("__schema") && ex.resp_body.contains("\"__schema\"") {
        return [#{ rule: "graphql.introspection", severity: "medium", title: "GraphQL introspection is enabled", evidence: ex.method + " " + ex.url, dedup_key: ex.url_template }];
    }
    []
}
