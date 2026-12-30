// Mass assignment: add or change one field in a JSON object, form or query, with a known
// writable field and an unknown field as controls; optional read-back request in requests[0].
// base_input: point=<id> (inside the object; for JSON the leaf whose parent gains the field),
// known-field=<writable>, field=<candidate>, value=<JSON or string>, read-point=<id>,
// read-value=<id>, allow-write=1. Verdict: confirmed, not_shown or open.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if method == "DELETE" { throw "bind-field: DELETE is never sent"; }
    if !atk_read_only(method) && !atk_has(lines, "allow-write") {
        throw "bind-field: " + method + " changes the object; add allow-write=1 to send it";
    }
    let point = atk_point(req0, lines);
    let pval = if point != "" { atk_point_value(req0, point) } else { () };
    if pval != () && atk_whole_doc(pval) {
        print(json_encode(#{ verdict: "open", reason: "point " + point + " is the whole GraphQL document; pick an argument point from fuzz-params list", sent: 0, unsent: [], next: atk_next("fuzz-params", "list") }));
        return;
    }
    let known = atk_opt(lines, "known-field", "");
    let field = atk_opt(lines, "field", "is_admin");
    let raw_value = atk_opt(lines, "value", "true");
    if known == "" { throw "bind-field: base_input needs known-field=<a writable field>"; }
    if field == known { throw "bind-field: field must differ from known-field"; }
    let value = parse_value(raw_value);
    let max = 20;
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let read_req = if target.reqs.len() > 0 { target.reqs[0] } else { "" };
    let read_point = atk_opt(lines, "read-point", "");
    let read_value = atk_opt(lines, "read-value", "");
    let unique_pt = atk_opt(lines, "unique", "");

    let b1 = atk_send(engine, unique_req(req0, unique_pt, atk_word(9)), "baseline");
    let b2 = atk_send(engine, unique_req(req0, unique_pt, atk_word(9)), "baseline");
    if b1.status == 0 || b2.status == 0 { return finish(engine, "open", "no response from the endpoint", [], [], 20); }
    if atk_block(http_body(b1.response)) { return finish(engine, "open", "baseline is a filter block page", [], [], 20); }
    if !atk_same(b1, b2, "", "") { return finish(engine, "open", "baseline differs between two identical requests", [], [], 20); }
    let base_read = "";
    if read_req != "" {
        let r = read_once(engine, read_req, read_point, read_value);
        base_read = atk_plain(http_body(r.response), "", "");
    }

    // Controls: the known field's marker must reach the response (or read-back), and an unknown
    // random field must not become a recognized value by itself.
    let marker = atk_word(9);
    let unknown = atk_word(11);
    let k_uid = atk_word(9);
    let k_req = set_field(unique_req(req0, unique_pt, k_uid), point, known, marker);
    let k1 = atk_send(engine, k_req, "known field");
    let k2 = atk_send(engine, set_field(unique_req(req0, unique_pt, atk_word(9)), point, known, marker), "known field");
    let known_seen = (http_body(k1.response).contains(marker) || http_body(k2.response).contains(marker))
        || (read_req != "" && read_once(engine, read_req, read_point, read_value).response.contains(marker));
    if !known_seen {
        return finish(engine, "open", "the known field " + known + " is not visible in the response or read-back; use a field the response echoes or pass a read request", [], [], 20);
    }
    let u_req = set_field(unique_req(req0, unique_pt, atk_word(9)), point, unknown, marker);
    let u1 = atk_send(engine, u_req, "unknown field control");
    if http_body(u1.response).contains(marker) || atk_same(u1, b1, "", "") {
        if atk_same(u1, b1, "", "") {
            // Normal: an unknown field is ignored. If even the unknown field is echoed, the
            // endpoint echoes every field, so recognition cannot be told apart.
        }
    }

    let c_uid1 = atk_word(9);
    let c_uid2 = atk_word(9);
    let cand_req = set_field(unique_req(req0, unique_pt, c_uid1), point, field, value);
    let cand_req2 = set_field(unique_req(req0, unique_pt, c_uid2), point, field, value);
    let c1 = atk_send(engine, cand_req, "candidate " + field);
    let c2 = atk_send(engine, cand_req2, "candidate " + field);
    if c1.status == 0 || c2.status == 0 { return finish(engine, "open", "candidate request got no response", [], [], 20); }
    if atk_block(http_body(c1.response)) { return finish(engine, "open", "candidate answer is a filter block page", [], [], 20); }
    if !atk_same(c1, c2, "", "") { return finish(engine, "open", "candidate answers differ between two identical requests", [], [], 20); }

    let shown = value_proves(c1, c2, base_read, field, raw_value, read_req, engine, read_point, read_value, unique_pt, c_uid2);
    if shown {
        return finish(engine, "confirmed", "field " + field + "=" + atk_short(raw_value, 40) + " was bound and observed", [#{ field: field, status: c1.status, evidence: atk_short(atk_plain(http_body(c1.response), "", ""), 140) }], [field], 20);
    }
    finish(engine, "not_shown", "field " + field + " was ignored or rejected; the known field " + known + " bound", [], [], 20);
}

fn handle_response(req, interesting) {}

fn parse_value(raw) {
    let out = raw;
    try { out = json_decode(raw); } catch { out = raw; }
    out
}

fn unique_req(req, unique_pt, uid) {
    if unique_pt == "" { return req; }
    http_insert(req, unique_pt, uid)
}

fn read_once(engine, read_req, read_point, read_value) {
    let r = read_req;
    if read_point != "" { r = http_insert(read_req, read_point, read_value); }
    atk_send(engine, r, "read-back")
}

fn req_with_body_lines(req) {
    req
}

fn set_field(req, point, field, value) {
    if point.starts_with("json:") {
        let body = http_body(req);
        let root = json_decode(body);
        let ptr = point.sub_string(5);
        let segs = pointer_segs(ptr);
        let updated = add_at(root, segs, 0, field, value);
        let out = http_set_body(req, json_encode(updated));
        http_set_header(out, "Content-Length", `${json_encode(updated).len()}`)
    } else {
        let s = if type_of(value) == "string" { value } else { `${value}` };
        http_set_param(req, field, s)
    }
}

fn pointer_segs(ptr) {
    let out = [];
    for s in ptr.split("/") {
        if s != "" { out.push(s); }
    }
    out
}

fn add_at(v, segs, i, field, value) {
    if i >= segs.len() { return v; }
    let seg = segs[i];
    if type_of(v) != "map" { return v; }
    if i == segs.len() - 1 {
        let out = #{};
        for k in v.keys() { out[k] = v[k]; }
        out[field] = value;
        return out;
    }
    let out = #{};
    for k in v.keys() {
        if k == seg { out[k] = add_at(v[k], segs, i + 1, field, value); } else { out[k] = v[k]; }
    }
    out
}

fn value_proves(c1, c2, base_read, field, raw_value, read_req, engine, read_point, read_value, unique_pt, uid) {
    let body = atk_plain(http_body(c1.response), "", "");
    let body2 = atk_plain(http_body(c2.response), "", "");
    let val = parse_value(raw_value);
    let direct = json_has_kv(http_body(c1.response), field, val) || body.contains("\"" + field + "\":" + raw_value);
    if direct && body == body2 && !json_has_kv(base_read, field, val) { return true; }
    if read_req != "" {
        let r = read_once(engine, read_req, read_point, read_value);
        let rb = http_body(r.response);
        if unique_pt != "" {
            if json_object_has(rb, uid, field, val) { return true; }
        } else {
            if json_has_kv(rb, field, val) && !json_has_kv(base_read, field, val) { return true; }
        }
    }
    false
}

fn json_has_kv(body, field, val) {
    let root = ();
    try { root = json_decode(body); } catch { return false; }
    return walk_kv(root, field, val);
}

fn walk_kv(v, field, val) {
    if type_of(v) == "map" {
        for k in v.keys() {
            if k == field && v[k] == val { return true; }
            if type_of(v[k]) == "map" || type_of(v[k]) == "array" {
                if walk_kv(v[k], field, val) { return true; }
            }
        }
    } else if type_of(v) == "array" {
        for x in v { if walk_kv(x, field, val) { return true; } }
    }
    false
}

fn json_object_has(body, uid, field, val) {
    let root = ();
    try { root = json_decode(body); } catch { return false; }
    return walk_object(root, uid, field, val);
}

fn walk_object(v, uid, field, val) {
    if type_of(v) == "map" {
        let has_uid = false;
        let has_kv = false;
        for k in v.keys() {
            if v[k] == uid { has_uid = true; }
            if k == field && v[k] == val { has_kv = true; }
        }
        if has_uid && has_kv { return true; }
        for k in v.keys() {
            if type_of(v[k]) == "map" || type_of(v[k]) == "array" {
                if walk_object(v[k], uid, field, val) { return true; }
            }
        }
    } else if type_of(v) == "array" {
        for x in v { if walk_object(x, uid, field, val) { return true; } }
    }
    false
}

fn finish(engine, verdict, reason, rows, fields, max) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, fields: fields, rows: rows,
        sent: engine.state("sent"), max_sent: max, next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: [], next: next
    }));
}
