// OS command injection (CWE-78): command output in the response, shell delays, plus
// {{oast:cmdi-oob}} lookups for blind cases (the out-of-band hit is filed when it arrives).

fn remediation() {
    "Do not pass user input to a shell; call programs with an argument vector and validate values against an allow-list."
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    let file_re = "root:[^:\\n]*:0:0:|\\[fonts\\]";
    let base_file = regex_is_match(file_re, base.body);
    for p in kg_points(ex, 20) {
        let t = kg_token();
        let echo = t + "$((7*191))";
        let hit = false;
        for q in kg_take([";echo " + echo, "|echo " + echo, "$(echo " + echo + ")", "`echo " + echo + "`", "&&echo " + echo,
                ";cat /etc/passwd", "&type %SYSTEMROOT%\\win.ini", "|type %SYSTEMROOT%\\win.ini"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            let m = "";
            if r.body.contains(t + "1337") {
                m = t + "1337";
            } else if !base_file {
                let f = regex_find(file_re, r.body);
                if f != () { m = f; }
            }
            if m != "" {
                found.push(kg_issue("cmdi-output", "OS command injection", "critical", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, m),
                    "A shell command in the value ran on the server and its output came back in the response.",
                    "78", remediation()));
                hit = true;
                break;
            }
        }
        if hit { continue; }
        if base.ms <= 3000 {
            for q in kg_time([";sleep 5;", "|sleep 5", "$(sleep 5)", "`sleep 5`", "&& sleep 5 &&", "& ping -n 6 127.0.0.1 &"]) {
                let r = scan.probe(ex.id, p.id, p.value + q);
                if r.ms >= base.ms + 4500 {
                    let again = scan.probe(ex.id, p.id, p.value + q);
                    if again.ms >= base.ms + 4500 {
                        found.push(kg_issue("cmdi-time", "OS command injection", "critical", "firm", p, again,
                            "payload " + q + " delayed the response by " + (again.ms - base.ms) + " ms (twice)",
                            "A shell command in the value ran on the server.",
                            "78", remediation()));
                        hit = true;
                        break;
                    }
                }
            }
        }
        if hit { continue; }
        // Blind: a DNS lookup of a fresh OAST domain.
        kg_blind(ex.id, p.id, p.value + ";nslookup {{oast:cmdi-oob}};", #{});
        kg_blind(ex.id, p.id, p.value + "$(nslookup {{oast:cmdi-oob}})", #{});
    }
    found
}
