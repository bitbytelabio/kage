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

// `query` with the first pair named `name` replaced by `name<suffix>=<value>`.
fn rewrite(query, name, suffix, value) {
    let res = [];
    let done = false;
    for it in query.split("&") {
        let kv = it.split("=");
        if !done && kv.len() > 0 && url_decode(kv[0]) == name {
            res.push(url_encode(name) + suffix + "=" + value);
            done = true;
        } else if it != "" {
            res.push(it);
        }
    }
    kg_join(res, "&")
}

// "" when the operator probes look like injection, else a description of what they showed.
fn operator_hit(ex, base, p, t) {
    let orig = p.value;
    let numeric = regex_is_match("^-?[0-9]+(\\.[0-9]+)?$", orig);
    let ne = ();
    let eqr = ();
    let eqo = ();
    if p.kind == "json" && !p.id.contains(">") {
        let o = if numeric { orig } else { json_encode(orig) };
        ne = scan.probe(ex.id, p.id, "{\"$ne\":\"" + t + "\"}", #{raw: true});
        eqr = scan.probe(ex.id, p.id, "{\"$eq\":\"" + t + "b\"}", #{raw: true});
        eqo = scan.probe(ex.id, p.id, "{\"$eq\":" + o + "}", #{raw: true});
    } else if p.id == "query:" + p.name {
        let qs = kg_query(ex);
        let path = kg_path(ex) + "?";
        ne = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, "%5B%24ne%5D", t)});
        eqr = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, "%5B%24eq%5D", t + "b")});
        eqo = scan.probe(ex.id, "", "", #{path: path + rewrite(qs, p.name, "%5B%24eq%5D", url_encode(orig))});
    } else if p.kind == "form" && !p.id.contains(">") {
        let body = history.request(ex.id).body;
        ne = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, "%5B%24ne%5D", t)});
        eqr = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, "%5B%24eq%5D", t + "b")});
        eqo = scan.probe(ex.id, "", "", #{body: rewrite(body, p.name, "%5B%24eq%5D", url_encode(orig))});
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
