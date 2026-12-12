// XSLT injection (CWE-91): an XSLT element in the value evaluated by the server, proven by
// the parser's vendor name and a control payload that must not print it.

fn vendors() {
    "(libxslt|Saxonica|SAXON|Apache Software Foundation|Xalan|Microsoft|Transformiix)"
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if regex_is_match(vendors(), base.body) {
        return found;
    }
    for p in kg_points(ex, 30) {
        let raw = p.kind == "xml";
        // `[payload, appended to the value]`: an XPath expression replaces the value instead.
        for e in kg_take([["<xsl:value-of select=\"system-property('xsl:vendor')\"/>", true], ["\"/><xsl:value-of select=\"system-property('xsl:vendor')\"/><!--", true], ["system-property('xsl:vendor')", false]]) {
            let q = e[0];
            let sent = if e[1] { p.value + q } else { q };
            let r = scan.probe(ex.id, p.id, sent, #{raw: raw});
            let m = regex_find(vendors(), r.body);
            if m == () {
                continue;
            }
            // The control names a vendor function that does not exist: it prints nothing.
            let q2 = q;
            q2.replace("xsl:vendor", "xsl:vedor");
            let c = scan.probe(ex.id, p.id, if e[1] { p.value + q2 } else { q2 }, #{raw: raw});
            if regex_find(vendors(), c.body) == () {
                found.push(kg_issue("xslt-injection", "XSLT injection", "high", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, m),
                    "XSLT in the value was evaluated: system-property('xsl:vendor') returned the XSLT processor's name, so the stylesheet is built from user input (file and network access follow).",
                    "91", "Never build XSLT from user input; pass values as parameters and disable document() and external entity access."));
                break;
            }
        }
    }
    found
}
