// Exposed source maps and stack traces.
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
            out.push(#{ rule: "disclosure.sourcemap", severity: "info", title: "JavaScript source map exposed", evidence: found, dedup_key: ex.url_template });
        }
    }
    for p in [`Traceback \(most recent call last\)`, `at [\w.$]+\(\w+\.java:\d+\)`, `(?:Fatal error|Warning):.* on line \d+`, `System\.[\w.]+Exception`, `node_modules/.+:\d+:\d+`] {
        let m = regex_find(p, ex.resp_body);
        if type_of(m) == "string" {
            out.push(#{ rule: "disclosure.stack_trace", severity: "medium", title: "Stack trace in a response", evidence: m, dedup_key: ex.url_template });
            break;
        }
    }
    out
}
