// CRLF / HTTP response header injection (CWE-113).

// `[payload, raw]` line breaks before an injected header; the third is U+560D U+560A, whose low
// bytes are CR LF once a server truncates them.
fn payloads(t) {
    [["%0d%0aX-Kage-Injected:%20" + t, true], ["%0aX-Kage-Injected:%20" + t, true], ["%E5%98%8D%E5%98%8AX-Kage-Injected:%20" + t, true], ["%250d%250aX-Kage-Injected:%20" + t, true]]
}

fn check(ex) {
    let found = [];
    let t = kg_token();
    for p in kg_points(ex, 40) {
        if !["query", "path", "header", "cookie", "form"].contains(p.kind) {
            continue;
        }
        for q in kg_take(payloads(t)) {
            let r = scan.probe(ex.id, p.id, p.value + q[0], #{raw: q[1]});
            if kg_header(r, "x-kage-injected") == t {
                found.push(kg_issue("crlf-injection", "HTTP response header injection (CRLF)", "medium", "certain", p, r,
                    "X-Kage-Injected: " + t,
                    "Line breaks in the value end up in the response headers, allowing header injection, cache poisoning or response splitting.",
                    "113", "Reject or encode CR and LF in values written to headers; use the framework's header APIs."));
                break;
            }
        }
    }
    found
}
