// CRLF / HTTP response header injection (CWE-113).

// `[payload, raw]` line breaks before an injected header; the third is U+560D U+560A, whose low
// bytes are CR LF once a server truncates them. The header name carries the random token.
fn payloads(t) {
    let h = "X-" + t + ":%20";
    [["%0d%0a" + h + t, true], ["%0a" + h + t, true], ["%E5%98%8D%E5%98%8A" + h + t, true], ["%250d%250a" + h + t, true]]
}
fn check(ex) {
    let found = [];
    let t = kg_token();
    let hname = "X-" + t;
    for p in kg_points(ex, 40) {
        if !["query", "path", "header", "cookie", "form"].contains(p.kind) {
            continue;
        }
        for q in kg_take(payloads(t)) {
            let r = scan.probe(ex.id, p.id, p.value + q[0], #{raw: q[1]});
            if kg_header(r, hname.to_lower()) == t {
                found.push(kg_issue("crlf-injection", "HTTP response header injection (CRLF)", "medium", "certain", p, r,
                    hname + ": " + t,
                    "Line breaks in the value end up in the response headers, allowing header injection, cache poisoning or response splitting.",
                    "113", "Reject or encode CR and LF in values written to headers; use the framework's header APIs."));
                break;
            }
        }
    }
    found
}
