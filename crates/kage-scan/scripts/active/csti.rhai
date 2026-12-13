// Client-side template injection (CWE-1336): Angular or Vue template syntax kept verbatim in
// an HTML page, which the browser's framework then evaluates. A detected framework version
// adds its sandbox escape from PortSwigger's XSS cheat sheet to the finding; on Vue pages,
// cheat-sheet directives are tried where mustaches are filtered.

// " Sandbox escape for … : <vector>" for the framework version, or "" when unknown.
fn escape_note(vue, ver) {
    if ver == "" {
        return "";
    }
    let items = scan.xss_cheatsheet(if vue { "vuejs" } else { "angularjs" }, #{version: ver, type: "reflected", csp: false, max: 1}).items;
    if items.is_empty() {
        return "";
    }
    " Sandbox escape for " + (if vue { "Vue " } else { "AngularJS " }) + ver + " (PortSwigger XSS cheat sheet): " + items[0].code
}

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
    let vue = fw.to_lower().contains("vue") || fw.to_lower().contains("v-cloak");
    let vm = regex_find(if vue {
        "(?i)vue(?:\\.js)?[@/-]v?[0-9]+(?:\\.[0-9]+){0,2}"
    } else {
        "(?i)angular(?:js|\\.js)?[@/-]v?[0-9]+\\.[0-9]+\\.[0-9]+|/[0-9]+\\.[0-9]+\\.[0-9]+/angular(?:\\.min)?\\.js|AngularJS v[0-9]+\\.[0-9]+\\.[0-9]+"
    }, base.body);
    let ver = "";
    if vm != () {
        let n = regex_find("[0-9]+(?:\\.[0-9]+){0,2}", vm);
        if n != () {
            ver = n;
        }
    }
    let remediation = "Never put user input into a client-side template; pass it as data (text bindings), and render user content inside ng-non-bindable or v-pre.";
    let points = kg_points(ex, 30);
    for p in points {
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let e = "" + a + "*" + b;
        let q = "{{" + e + "}}";
        let r = scan.probe(ex.id, p.id, p.value + q);
        if kg_html(r) && r.body.contains(q) && !r.body.contains("" + (a * b)) {
            found.push(kg_issue("csti", "Client-side template injection", "high", if firm { "firm" } else { "tentative" }, p, r,
                kg_around(r.body, q),
                "Template syntax in the value is kept verbatim in a page of an Angular/Vue app, so the browser evaluates it: expression injection, and usually script execution through a framework sandbox escape." + escape_note(vue, ver),
                "1336", remediation));
            break;
        }
    }
    if found.is_empty() && vue && kg_strength() != "low" {
        let opts = if ver == "" { #{type: "reflected"} } else { #{type: "reflected", version: ver} };
        let candidates = [];
        for it in scan.xss_cheatsheet("vuejs", opts).items {
            if !it.code.contains("{{") {
                candidates.push(it);
            }
        }
        if kg_strength() == "medium" && candidates.len() > 4 {
            candidates.truncate(4);
        }
        for p in points {
            let hit = kg_xss_reflects(ex, p, p.value, candidates);
            if hit != () {
                found.push(kg_issue("csti", "Client-side template injection (Vue directive)", "high", "firm", p, hit.r,
                    "vector " + hit.item.code + " → " + kg_around(hit.r.body, hit.item.code),
                    "A Vue directive sent in the value is kept verbatim in a page of a Vue app, so the framework evaluates it as an expression and runs script.",
                    "1336", remediation));
                break;
            }
        }
    }
    found
}
