// Server-side template injection (CWE-1336): template arithmetic evaluated by the server.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for p in kg_points(ex, 40) {
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let e = "" + a + "*" + b;
        let n = "" + (a * b);
        let v = "v" + kg_token();
        let payloads = ["{{" + e + "}}", "${" + e + "}", "<%= " + e + " %>", "#{" + e + "}", "{" + e + "}", "*{" + e + "}",
            "{{=" + e + "}}", "@(" + e + ")", "[[${" + e + "}]]", "#set($" + v + "=" + e + ")${" + v + "}", "<#assign " + v + "=" + e + ">${" + v + "}", "%{" + e + "}"];
        for q in kg_take(payloads) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.body.contains(n) && !base.body.contains(n) && !r.body.contains(q) {
                found.push(kg_issue("ssti", "Server-side template injection", "high", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, n),
                    "Template syntax in the value was evaluated (" + e + " = " + n + "), which usually leads to remote code execution.",
                    "1336", "Never build templates from user input; pass values as template data, and sandbox the engine if templates must be user-editable."));
                break;
            }
        }
    }
    found
}
