// GraphQL introspection answered.
fn rules() {
    [
        #{ id: "graphql.introspection", name: "GraphQL introspection enabled", severity: "medium", confidence: "certain",
           background: "The GraphQL endpoint answers introspection queries, handing out its full schema, including internal or unused operations worth attacking.",
           remediation: "Disable introspection in production.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
    ]
}
fn scan(ex) {
    if (ex.req_body.contains("__schema") || ex.url.contains("__schema")) && ex.resp_body.contains("\"__schema\"") {
        return [#{ rule: "graphql.introspection", severity: "medium", title: "GraphQL introspection is enabled", evidence: ex.method + " " + ex.url, dedup_key: ex.url_template, marker: "__schema" }];
    }
    []
}
