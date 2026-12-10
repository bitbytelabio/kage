// Helpers shared by the built-in active checks (prepended to each check).

// The first `max` insertion points of the exchange.
fn kg_points(ex, max) {
    let ps = scan.points(ex.id).items;
    if ps.len() > max {
        ps.truncate(max);
    }
    ps
}

// A short random marker.
fn kg_token() {
    "kg" + hex_encode(random_bytes(4))
}

// Up to 160 characters of `body` around `needle` ("" when absent).
fn kg_around(body, needle) {
    let i = body.index_of(needle);
    if i < 0 {
        return "";
    }
    let start = if i > 60 { i - 60 } else { 0 };
    body.sub_string(start, 160)
}

// The first value of response header `name`, or "".
fn kg_header(r, name) {
    let want = name.to_lower();
    for h in r.headers {
        if h[0].to_lower() == want {
            return h[1];
        }
    }
    ""
}

// An issue map for job scan (exchange = the probe that proved it).
fn kg_issue(rule, title, severity, confidence, p, r, evidence, detail, cwe, remediation) {
    #{
        rule: rule,
        title: title + " in " + p.kind + " " + p.name,
        severity: severity,
        confidence: confidence,
        evidence: evidence,
        detail: detail,
        cwe: cwe,
        remediation: remediation,
        exchange: r.x
    }
}
