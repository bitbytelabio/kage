// HTML served without a Content-Security-Policy (one issue per host).
fn scan(ex) {
    if ex.status == 200 && ex.content_type.to_lower().contains("text/html") && type_of(header(ex.resp_head, "Content-Security-Policy")) != "string" {
        return [#{ rule: "headers.no_csp", severity: "info", title: "HTML served without a Content-Security-Policy", evidence: ex.url, dedup_key: "" }];
    }
    []
}
