// Path traversal (CWE-22): reading well-known files outside the web root.

fn check(ex) {
    let found = [];
    let payloads = [
        ["../../../../../../../../etc/passwd", false],
        ["..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", true],
        ["....//....//....//....//....//....//etc/passwd", false],
        ["/etc/passwd", false],
        ["..\\..\\..\\..\\..\\..\\windows\\win.ini", false],
        ["file:///etc/passwd", false]
    ];
    let base = scan.probe(ex.id);
    let file_re = ["root:[^:\\n]*:0:0:", "\\[(fonts|extensions)\\]"];
    for re in file_re {
        if regex_is_match(re, base.body) {
            // The page already shows such content: nothing to prove here.
            return found;
        }
    }
    for p in kg_points(ex, 40) {
        for q in kg_take(payloads) {
            let r = scan.probe(ex.id, p.id, q[0], #{raw: q[1]});
            let m = regex_find("root:[^:\\n]*:0:0:", r.body);
            if m == () {
                m = regex_find("\\[(fonts|extensions)\\]", r.body);
            }
            if m != () {
                found.push(kg_issue("path-traversal", "Path traversal / local file read", "high", "certain", p, r,
                    "payload " + q[0] + " → " + kg_around(r.body, m),
                    "The value is used as a file path: the response contains a system file.",
                    "22", "Map user input to an allow-list of file identifiers; if paths are needed, canonicalize and check they stay under the intended directory."));
                break;
            }
        }
    }
    found
}
