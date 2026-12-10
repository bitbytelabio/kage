// OS command injection (CWE-78): shell delays, plus {{oast}} lookups for blind cases (the
// out-of-band hit is filed when it arrives).

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.ms > 3000 {
        return found;
    }
    for p in kg_points(ex, 20) {
        for q in kg_time([";sleep 5;", "|sleep 5", "$(sleep 5)", "`sleep 5`", "&& sleep 5 &&", "& ping -n 6 127.0.0.1 &"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.ms >= base.ms + 4500 {
                let again = scan.probe(ex.id, p.id, p.value + q);
                if again.ms >= base.ms + 4500 {
                    found.push(kg_issue("cmdi-time", "OS command injection", "critical", "firm", p, again,
                        "payload " + q + " delayed the response by " + (again.ms - base.ms) + " ms (twice)",
                        "A shell command in the value ran on the server.",
                        "78", "Do not pass user input to a shell; call programs with an argument vector and validate values against an allow-list."));
                    break;
                }
            }
        }
        // Blind: a DNS lookup of a fresh OAST domain.
        kg_blind(ex.id, p.id, p.value + ";nslookup {{oast}};", #{});
        kg_blind(ex.id, p.id, p.value + "$(nslookup {{oast}})", #{});
    }
    found
}
