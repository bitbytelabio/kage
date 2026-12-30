// Server-side code injection (CWE-94): printing an arithmetic result, else sleeping, in PHP,
// JavaScript, Python and ASP snippets written into the value.

fn remediation() {
    "Never eval, include or interpolate user input as code; use a fixed set of commands and validate values against an allow-list."
}

// `[language, payload]` cases whose evaluation prints `a * b` (`a` `b` are digits).
fn print_cases(a, b, v) {
    let e = "" + a + "*" + b;
    [
        ["PHP", ";print(" + e + ");"],
        ["PHP", "';print(" + e + ");$" + v + "='"],
        ["PHP", "\";print(" + e + ");$" + v + "=\""],
        ["PHP", "${@print(" + e + ")}"],
        ["JavaScript", "'+(" + e + ")+'"],
        ["JavaScript", "\"+(" + e + ")+\""],
        ["Python", "'+str(" + e + ")+'"],
        ["Python", "\"+str(" + e + ")+\""],
        ["ASP", "'+response.write(" + e + ")+'"],
        ["ASP", "\"+response.write(" + e + ")+\""]
    ]
}

fn delay_cases(v) {
    ["';sleep({s});$" + v + "='", ";sleep({s});", "'+__import__('time').sleep({s})+'", "\"+__import__('time').sleep({s})+\""]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for p in kg_points(ex, 30) {
        let hit = false;
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let n = "" + (a * b);
        let v = "v" + kg_token();
        for c in kg_take(print_cases(a, b, v)) {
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
        if hit {
            continue;
        }
        let late = kg_delay_confirm(ex, p, delay_cases(v), base);
        if late != () {
            found.push(kg_issue("code-injection", "Server-side code injection (delay)", "critical", "firm", p, late.r, late.evidence,
                "Code written into the value ran on the server: the response waited as long as the code asked for.",
                "94", remediation()));
        }
    }
    found
}
