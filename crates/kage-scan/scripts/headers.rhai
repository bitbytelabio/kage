// HTML served without a Content-Security-Policy (one issue per host).
fn rules() {
    [
        #{ id: "headers.no_csp", name: "Content Security Policy not set", severity: "info", confidence: "certain",
           background: "An HTML page is served without a Content-Security-Policy header. A policy limits what injected script can load and run, reducing the impact of XSS.",
           remediation: "Send a restrictive Content-Security-Policy on HTML responses.",
           cwe: [693], references: ["https://cwe.mitre.org/data/definitions/693.html"] },
    ]
}
fn scan(ex) {
    if ex.status == 200 && ex.content_type.to_lower().contains("text/html") && type_of(header(ex.resp_head, "Content-Security-Policy")) != "string" {
        return [#{ rule: "headers.no_csp", severity: "info", title: "HTML served without a Content-Security-Policy", evidence: ex.url, dedup_key: "" }];
    }
    []
}
