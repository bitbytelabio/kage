// Server-side includes (CWE-97): two variables set and printed by SSI directives; only an
// executing server prints them adjacent.

fn check(ex) {
    let found = [];
    for p in kg_points(ex, 30) {
        let a = kg_token();
        let b = kg_token();
        let va = "a" + kg_token();
        let vb = "b" + kg_token();
        let d = "<!--#set var=\"" + va + "\" value=\"" + a + "\"--><!--#set var=\"" + vb + "\" value=\"" + b + "\"--><!--#echo var=\"" + va + "\"--><!--#echo var=\"" + vb + "\"-->";
        for q in kg_take([d, "\">" + d + "<"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.body.contains(a + b) {
                found.push(kg_issue("ssi", "SSI injection", "high", "firm", p, r,
                    kg_around(r.body, a + b),
                    "Server-side includes written into the value were executed: the page set both variables and printed them next to each other.",
                    "97", "Do not enable SSI (AddOutputFilter INCLUDES, mod_ssi) for pages that echo user input; encode or reject SSI directives."));
                break;
            }
        }
    }
    found
}
