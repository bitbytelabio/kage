// NoSQL injection (CWE-943): driver errors from malformed values, then MongoDB query
// operators ($ne, $eq) injected into JSON, query-string and form values.

fn errors() {
    [
        "MongoError", "MongoServerError", "MongoResultException", "MongoQueryException",
        "(?i)unterminated string literal", "(?i)SyntaxError: (?:missing|unexpected|unterminated)",
        "(?i)unknown operator: \\$", "(?i)Cast to ObjectId failed", "(?i)BSON(?:Obj|Element)",
        "E11000 duplicate key"
    ]
}

fn nosql_error(body) {
    for re in errors() {
        let m = regex_find(re, body);
        if m != () {
            return m;
        }
    }
    ""
}

// 1-based occurrence index encoded in `p.id` (`<kind>:<name>` → 1, `<kind>:<name>#<k>` → k).
fn point_occ(p) {
    let base = p.kind + ":" + p.name;
    if p.id.starts_with(base + "#") {
        let rest = p.id.sub_string(base.len() + 1);
        if regex_is_match("^[1-9][0-9]*$", rest) {
            return parse_int(rest);
        }
    }
    1
}

// Encodes a JSON point's original value for `{"$eq": <val>}` preserving its JSON token type.
fn json_orig(p) {
    let orig = p.value;
    if "json_string" in p && type_of(p.json_string) == "bool" {
        if p.json_string {
            return json_encode(orig);
        }
        return orig;
    }
    // Fallback when `p.json_string` is absent: keep only valid RFC 8259 numbers, booleans and
    // null unquoted (rejecting leading zeros such as "01234" or "-01", which are JSON strings).
    if orig == "true" || orig == "false" || orig == "null"
        || regex_is_match("^-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$", orig)
    {
        orig
    } else {
        json_encode(orig)
    }
}

// `query` with the `occ`-th (1-based) pair named `name` replaced by `name<suffix>=<value>`.
fn rewrite(query, name, occ, suffix, value) {
    let res = [];
    let seen = 0;
    for it in query.split("&") {
        if it == "" {
            continue;
        }
        let kv = it.split("=");
        let decoded = "";
        try {
            decoded = url_decode(kv[0]);
        } catch {
            res.push(it);
            continue;
        }
        if decoded == name {
            seen += 1;
            if seen == occ {
                res.push(url_encode(name) + suffix + "=" + value);
                continue;
            }
        }
        res.push(it);
    }
    kg_join(res, "&")
}

// "" when the operator probes look like injection, else a description of what they showed.
fn operator_hit(ex, base, p, t) {
    let orig = p.value;
    let ne = ();
    let eqr = ();
    let eqo = ();
    if p.kind == "json" && !p.id.contains(">") {
        let o = json_orig(p);
        ne = scan.probe(ex.id, p.id, "{\"$ne\":\"" + t + "\"}", #{raw: true});
        eqr = scan.probe(ex.id, p.id, "{\"$eq\":\"" + t + "b\"}", #{raw: true});
        eqo = scan.probe(ex.id, p.id, "{\"$eq\":" + o + "}", #{raw: true});
    } else if p.kind == "query" && !p.id.contains(">") {
        let qs = kg_query(ex);
        let path = kg_path(ex) + "?";
        let occ = point_occ(p);
        ne = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, occ, "%5B%24ne%5D", t)});
        eqr = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, occ, "%5B%24eq%5D", t + "b")});
        eqo = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, occ, "%5B%24eq%5D", url_encode(orig))});
    } else if p.kind == "form" && !p.id.contains(">") {
        let body = history.request(ex.id).body;
        let occ = point_occ(p);
        ne = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, occ, "%5B%24ne%5D", t)});
        eqr = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, occ, "%5B%24eq%5D", t + "b")});
        eqo = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, occ, "%5B%24eq%5D", url_encode(orig))});
    }
    if type_of(ne) != "map" {
        return ();
    }
    let se = kg_similar(base, eqo);
    let sr = kg_similar(ne, eqr);
    if se >= 0.95 && ne.status < 400 && sr < 0.9 {
        // The $ne probe is the proof.
        return #{desc: "$ne answered like the original (" + se + ") while $eq of a random value did not (" + sr + ")", r: ne};
    }
    ()
}

fn remediation() {
    "Reject operator keys ($-prefixed) and object values: cast inputs to strings, query with a typed schema/serializer, and never pass user documents to $where."
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for p in kg_points(ex, 30) {
        let hit = false;
        for q in kg_take(["\"", "'", "//", "});", ");"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            let m = nosql_error(r.body);
            if m != "" && nosql_error(base.body) == "" {
                found.push(kg_issue("nosqli-error", "NoSQL injection (error-based)", "high", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, m),
                    "A malformed value made the server's NoSQL driver fail, so the value reaches a query unescaped.",
                    "943", remediation()));
                hit = true;
                break;
            }
        }
        if hit {
            continue;
        }
        let t = kg_token();
        let hit = operator_hit(ex, base, p, t);
        if hit != () {
            found.push(kg_issue("nosqli-operator", "NoSQL injection (query operators)", "high", "firm", p, hit.r,
                hit.desc,
                "A $ne operator in the value matched where a random $eq did not, so objects written into the value reach the database query.",
                "943", remediation()));
            continue;
        }
        if base.ms > 3000 {
            continue;
        }
        for q in kg_time(["';sleep(5000);var kg='", "\";sleep(5000);var kg=\"", "0;sleep(5000)", "' || sleep(5000) && 'kg'=='kg"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            if r.ms >= base.ms + 4500 {
                let again = scan.probe(ex.id, p.id, p.value + q);
                if again.ms >= base.ms + 4500 {
                    found.push(kg_issue("nosqli-time", "NoSQL injection (time-based)", "high", "firm", p, again,
                        "payload " + q + " delayed the response by " + (again.ms - base.ms) + " ms (twice)",
                        "A sleep expression written into the value ran in the database.",
                        "943", remediation()));
                    break;
                }
            }
        }
    }
    found
}
