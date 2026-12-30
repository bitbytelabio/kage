// Suspicious input transformation (CWE-20): the server evaluates, normalises or mangles the
// value (quote consumption, arithmetic, template/EL evaluation, Unicode quirks).

// `[name, payload, expected]` transformations applied to `l` and `r` around `a*b`.
fn transforms(l, r, a, b) {
    let e = "" + a + "*" + b;
    let n = "" + (a * b);
    [
        ["Quote consumption", l + "''" + r, l + "'" + r],
        ["Arithmetic evaluation", e, n],
        ["Expression evaluation", "${" + e + "}", n],
        ["Template evaluation", "@(" + e + ")", n],
        ["EL evaluation", "%{" + e + "}", n],
        ["Unicode normalisation", l + "\u212a" + r, l + "K" + r],
        ["URL decoding error", l + "\u0391" + r, l + "N\u0011" + r],
        ["Unicode byte truncation", l + "\uCF7B" + r, l + "{" + r],
        ["Unicode case conversion", l + "\u0131" + r, l + "I" + r],
        ["Unicode combining diacritic", l + ">\u0338" + r, l + "\u226F" + r],
        ["Fullwidth normalisation", l + "\uFF4B" + r, l + "{" + r],
        ["NFKC compatibility", "\uFF0F" + "etc", "/etc"],
        ["Backslash quote escape", l + "\\'" + r, l + "'" + r]
    ]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    let limit = if kg_strength() == "low" { 6 } else { 10 };
    for p in kg_points(ex, 20) {
        for i in 0..limit {
            let c = transforms(kg_token(), kg_token(), kg_rand(100, 9999), kg_rand(100, 9999))[i];
            let r = scan.probe(ex.id, p.id, c[1]);
            if !r.body.contains(c[2]) || base.body.contains(c[2]) {
                continue;
            }
            // Confirm with fresh values, so a coincidence in the page cannot pass.
            let c2 = transforms(kg_token(), kg_token(), kg_rand(100, 9999), kg_rand(100, 9999))[i];
            let r2 = scan.probe(ex.id, p.id, c2[1]);
            if !r2.body.contains(c2[2]) || base.body.contains(c2[2]) {
                continue;
            }
            found.push(kg_issue("suspect-transform", "Suspicious input transformation (" + c[0] + ")", "medium", "firm", p, r2,
                "payload " + c2[1] + " → " + kg_around(r2.body, c2[2]),
                "The server turned the payload into " + c2[2] + " before answering: something evaluates or normalises the value, which is what several injection classes need.",
                "20", "Find the code that evaluates or normalises the value and remove it; validate values against their expected shape."));
            break;
        }
    }
    found
}
