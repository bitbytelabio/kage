// Helpers shared by the built-in active checks (prepended to each check, after the job's
// `fn kg_strength()`, which returns "low", "medium" or "high").

// `max` scaled by the scan strength: a quarter at low (at least 1), twice at high.
fn kg_scale(max) {
    let s = kg_strength();
    if s == "low" {
        let n = max / 4;
        if n < 1 { 1 } else { n }
    } else if s == "high" {
        max * 2
    } else {
        max
    }
}

// The first insertion points of the exchange: `max` of them, scaled by the strength.
fn kg_points(ex, max) {
    let max = kg_scale(max);
    let ps = scan.points(ex.id).items;
    if ps.len() > max {
        ps.truncate(max);
    }
    ps
}

// The payloads to try: the first third (at least one) at low strength, all otherwise.
fn kg_take(list) {
    if kg_strength() == "low" {
        let n = list.len() / 3;
        if n < 1 { n = 1; }
        list.truncate(n);
    }
    list
}

// Time-based payloads: none at low strength (each costs seconds), all otherwise.
fn kg_time(list) {
    if kg_strength() == "low" { [] } else { list }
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

// A blind out-of-band probe: skipped (not fatal) when no OAST server is usable, so the
// check's other findings still land.
fn kg_blind(ex_id, point, payload, opts) {
    try {
        scan.probe(ex_id, point, payload, opts);
    } catch (e) {
        if !(type_of(e) == "map" && (e.code == "oast_unconfigured" || e.code == "oast_public")) {
            throw e;
        }
    }
}
