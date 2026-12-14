// Spring4Shell (CVE-2022-22965, CWE-94): the class-loader binding of Spring's data binder.
// A request the application rejects (400) with the class.module.classLoader pair and accepts
// without it is binding that pair.

fn vulnerability() {
    "class.module.classLoader.DefaultAssertionStatus=nonsense"
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status == 400 {
        return found;
    }
    let pair = vulnerability();
    if ex.method == "GET" {
        let attack = scan.probe(ex.id, "", "", #{path: kg_add_query(kg_target(ex), pair)});
        let control = scan.probe(ex.id, "", "", #{path: kg_add_query(kg_target(ex), "kgctl=nonsense")});
        if attack.status == 400 && control.status != 400 {
            found.push(kg_req_issue("spring4shell", "Spring4Shell (CVE-2022-22965)", "critical", "firm", attack,
                pair + " → 400, kgctl=nonsense → " + control.status,
                "Spring's data binder reacted to the class.module.classLoader property path, the condition the Spring4Shell exploit needs.",
                "94", "Upgrade Spring Framework (5.3.18, 5.2.20 or later) or run on Java 9+ with the documented workaround; never bind request parameters to a class-loader path."));
        }
        return found;
    }
    let ct = kg_req_header(ex, "content-type").to_lower();
    if !(ct.contains("application/x-www-form-urlencoded") || ct.contains("multipart/form-data")) {
        return found;
    }
    let body = history.request(ex.id).body;
    let attack_body = if body == "" { pair } else { body + "&" + pair };
    let control_body = if body == "" { "kgctl=nonsense" } else { body + "&kgctl=nonsense" };
    let attack = scan.probe(ex.id, "", "", #{body: attack_body});
    let control = scan.probe(ex.id, "", "", #{body: control_body});
    if attack.status == 400 && control.status != 400 {
        found.push(kg_req_issue("spring4shell", "Spring4Shell (CVE-2022-22965)", "critical", "firm", attack,
            pair + " → 400, kgctl=nonsense → " + control.status,
            "Spring's data binder reacted to the class.module.classLoader property path, the condition the Spring4Shell exploit needs.",
            "94", "Upgrade Spring Framework (5.3.18, 5.2.20 or later) or run on Java 9+ with the documented workaround; never bind request parameters to a class-loader path."));
    }
    found
}
