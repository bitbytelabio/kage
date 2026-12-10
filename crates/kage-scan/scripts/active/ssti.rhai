// Server-side template injection (CWE-1336): template arithmetic evaluated by the server.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for p in kg_points(ex, 40) {
        for q in kg_take(["{{7*191}}", "${7*191}", "<%= 7*191 %>", "#{7*191}", "{7*191}", "*{7*191}"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.body.contains("1337") && !base.body.contains("1337") && !r.body.contains(q) {
                found.push(kg_issue("ssti", "Server-side template injection", "high", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, "1337"),
                    "Template syntax in the value was evaluated (7*191 = 1337), which usually leads to remote code execution.",
                    "1336", "Never build templates from user input; pass values as template data, and sandbox the engine if templates must be user-editable."));
                break;
            }
        }
    }
    found
}
