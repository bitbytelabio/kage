// Exposed source maps and stack traces.
fn rules() {
    [
        #{ id: "disclosure.sourcemap", name: "JavaScript source map exposed", severity: "info", confidence: "firm",
           background: "A JavaScript file references a source map. Public source maps reveal the original client source, comments and internal paths.",
           remediation: "Do not deploy source maps publicly.",
           cwe: [540], references: ["https://cwe.mitre.org/data/definitions/540.html"] },
        #{ id: "disclosure.stack_trace", name: "Stack trace disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a stack trace. It reveals frameworks, file paths and code structure that help an attacker target the application.",
           remediation: "Disable detailed errors in production and return generic error pages.",
           cwe: [209], references: ["https://cwe.mitre.org/data/definitions/209.html"] },
    ]
}
fn is_javascript(ex) {
    let ct = ex.content_type.to_lower();
    let path = ex.url.split("?")[0].split("#")[0];
    ct.contains("javascript") || ct.contains("ecmascript") || path.ends_with(".js")
}
fn scan(ex) {
    let out = [];
    if is_javascript(ex) {
        let found = regex_find(`//[#@] sourceMappingURL=\S+`, ex.resp_body);
        if type_of(found) != "string" {
            let sm = header(ex.resp_head, "SourceMap");
            if type_of(sm) != "string" { sm = header(ex.resp_head, "X-SourceMap"); }
            if type_of(sm) == "string" { found = "SourceMap: " + sm; }
        }
        if type_of(found) == "string" {
            out.push(#{ rule: "disclosure.sourcemap", severity: "info", title: "JavaScript source map exposed", evidence: found, dedup_key: ex.url_template, marker: found });
        }
    }
    for p in [`Traceback \(most recent call last\)`, `at [\w.$]+\(\w+\.java:\d+\)`, `(?:Fatal error|Warning):.* on line \d+`, `System\.[\w.]+Exception`, `node_modules/.+:\d+:\d+`] {
        let m = regex_find(p, ex.resp_body);
        if type_of(m) == "string" {
            out.push(#{ rule: "disclosure.stack_trace", severity: "medium", title: "Stack trace in a response", evidence: m, dedup_key: ex.url_template, marker: m });
            break;
        }
    }
    out
}
