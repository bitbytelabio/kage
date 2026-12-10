// Server-side code injection (CWE-94): printing an arithmetic result, else sleeping, in PHP,
// JavaScript, Python and ASP snippets written into the value.

fn remediation() {
    "Never eval, include or interpolate user input as code; use a fixed set of commands and validate values against an allow-list."
}

// `[language, payload]` cases whose evaluation prints `a * b` (`a` `b` are digits).
fn print_cases(a, b) {
    let e = "" + a + "*" + b;
    [
        ["PHP", ";print(" + e + ");"],
        ["PHP", "';print(" + e + ");$kg='"],
        ["PHP", "\";print(" + e + ");$kg=\""],
        ["PHP", "${@print(" + e + ")}"],
        ["JavaScript", "'+(" + e + ")+'"],
        ["JavaScript", "\"+(" + e + ")+\""],
        ["Python", "'+str(" + e + ")+'"],
        ["Python", "\"+str(" + e + ")+\""],
        ["ASP", "'+response.write(" + e + ")+'"],
        ["ASP", "\"+response.write(" + e + ")+\""]
    ]
}

fn delay_cases() {
    ["';sleep(5);$kg='", ";sleep(5);", "'+__import__('time').sleep(5)+'", "\"+__import__('time').sleep(5)+\""]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for p in kg_points(ex, 30) {
        let hit = false;
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let n = "" + (a * b);
        for c in kg_take(print_cases(a, b)) {
            let q = c[1];
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.body.contains(n) && !base.body.contains(n) && !r.body.contains(q) {
                found.push(kg_issue("code-injection", "Server-side code injection (" + c[0] + ")", "critical", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, n),
                    "The server evaluated the " + c[0] + " code written into the value and returned its output, so arbitrary code can run.",
                    "94", remediation()));
                hit = true;
                break;
            }
        }
        if hit || base.ms > 3000 {
            continue;
        }
        for q in kg_time(delay_cases()) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.ms >= base.ms + 4500 {
                let again = scan.probe(ex.id, p.id, p.value + q);
                if again.ms >= base.ms + 4500 {
                    found.push(kg_issue("code-injection", "Server-side code injection (delay)", "critical", "firm", p, again,
                        "payload " + q + " delayed the response by " + (again.ms - base.ms) + " ms (twice)",
                        "Code written into the value ran on the server and slept for five seconds.",
                        "94", remediation()));
                    break;
                }
            }
        }
    }
    found
}
