// Parameter tampering (CWE-209 via malformed values): a broken or unexpected value makes the
// application answer with a stack trace or a framework error page.

fn patterns() {
    [
        ["at [A-Za-z0-9_.$]+\\([A-Za-z0-9_$]+\\.java:[0-9]+\\)", "firm"],
        ["javax\\.servlet\\.\\S+", "firm"],
        ["Traceback \\(most recent call last\\)", "firm"],
        ["(?i)<b>(?:Warning|Fatal error|Parse error)</b>:.{0,200} on line <b>[0-9]+", "firm"],
        ["System\\.[A-Za-z.]*Exception[\\s\\S]{0,400}\\s+at\\s+[A-Za-z0-9_.]+\\(", "firm"],
        ["at [A-Za-z0-9_.<>$]+ \\((?:/|[A-Z]:\\\\)[^)]+\\.js:[0-9]+:[0-9]+\\)", "firm"],
        ["ActiveRecord::[A-Za-z]+Error|ActionController::", "firm"],
        ["(?i)Microsoft (?:VBScript|OLE DB Provider for ODBC Drivers|JET Database Engine).{0,40}error", "firm"],
        ["Apache Tomcat.{0,200}(?:Caused by:|HTTP Status 500)", "firm"],
        ["(?i)ODBC.*Drivers.*error", "tentative"],
        [" on line <b>", "tentative"]
    ]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status != 200 {
        return found;
    }
    for p in kg_points(ex, 30) {
        if !["query", "form", "json", "multipart", "cookie"].contains(p.kind) {
            continue;
        }
        for v in kg_take(["", "@", "+", "|", "\x00", "[]", "%"]) {
            let r = scan.probe(ex.id, p.id, v);
            if r.status != 200 && r.status != 500 {
                continue;
            }
            if kg_similar(base, r) >= 0.98 {
                continue;
            }
            let hit = false;
            for pat in patterns() {
                let m = regex_find(pat[0], r.body);
                if m != () && regex_find(pat[0], base.body) == () {
                    found.push(kg_issue("param-tamper", "Error disclosure from a malformed value", "medium", pat[1], p, r,
                        "payload " + json_encode(v) + " → " + kg_around(r.body, m),
                        "A malformed value made the server answer with an internal error message (stack trace or framework error page), which leak paths, versions and code structure.",
                        "209", "Answer with a generic error page, log details server-side only, and validate values before they reach the framework."));
                    hit = true;
                    break;
                }
            }
            if hit {
                break;
            }
        }
    }
    found
}
