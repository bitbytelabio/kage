// Client-side template injection (CWE-1336): Angular or Vue template syntax kept verbatim in
// an HTML page, which the browser's framework then evaluates.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if !kg_html(base) {
        return found;
    }
    let fw = regex_find("(?i)\\bng-app\\b|\\bdata-ng-app\\b|angular(?:\\.min)?\\.js|\\bv-cloak\\b|vue(?:\\.min)?\\.js", base.body);
    if fw == () {
        return found;
    }
    let firm = fw.to_lower().contains("ng-app");
    for p in kg_points(ex, 30) {
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let e = "" + a + "*" + b;
        let q = "{{" + e + "}}";
        let r = scan.probe(ex.id, p.id, p.value + q);
        if kg_html(r) && r.body.contains(q) && !r.body.contains("" + (a * b)) {
            found.push(kg_issue("csti", "Client-side template injection", "high", if firm { "firm" } else { "tentative" }, p, r,
                kg_around(r.body, q),
                "Template syntax in the value is kept verbatim in a page of an Angular/Vue app, so the browser evaluates it: expression injection, and usually script execution through a framework sandbox escape.",
                "1336", "Never put user input into a client-side template; pass it as data (text bindings), and render user content inside ng-non-bindable or v-pre."));
            break;
        }
    }
    found
}
