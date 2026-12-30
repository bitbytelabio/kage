// Access-control matrix for one operation and point: owner baseline, anonymous control,
// missing-object control, another identity's headers, repeated boundary crossings.
// base_input: point=<id>, operation=METHOD /path (repeatable; {id} is the point value),
// other-header=Name: value / other-cookie=name=value, anon=1, missing=<value>, allow-write=1.
// Verdict: confirmed, not_shown or open. Only the exchange's host is contacted; DELETE is refused.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let points = http_insertion_points(req0);
    let point = atk_opt(lines, "point", "");
    if point != "" {
        if atk_point_value(req0, point) == () { throw "authz-matrix: unknown point " + point; }
    } else if points.len() == 1 {
        point = points[0].id;
    } else if points.len() > 1 {
        throw "authz-matrix: point=<id> is required; points: " + atk_join(point_ids(points), ", ");
    }
    let idval = if point != "" { atk_point_value(req0, point) } else { atk_opt(lines, "id", "1") };
    let ops = atk_list(lines, "operation");
    if ops.len() == 0 { ops = [""]; }
    let other = [];
    for d in lines {
        if d.starts_with("other-header=") { other.push(d.sub_string(13)); }
        if d.starts_with("other-cookie=") { other.push("Cookie: " + d.sub_string(13)); }
    }
    let allow_write = atk_has(lines, "allow-write");
    let missing = atk_opt(lines, "missing", "" + atk_num(100000, 999999));
    let max = 30;
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let unsent = [];
    let crossings = [];
    let cells = [];
    let unstable = false;
    let blocked = false;

    for op in ops {
        let req_op = req0;
        let method = atk_req_method(req0);
        if op != "" {
            let sp = op.index_of(" ");
            if sp < 1 { throw "authz-matrix: operation must be METHOD /path, got " + op; }
            method = op.sub_string(0, sp).to_upper();
            let path = op.sub_string(sp + 1).trim();
            if !atk_origin_path(path) {
                throw "authz-matrix: operation path must stay on the exchange host (no scheme or host): " + path;
            }
            let built = path.replace("{id}", `${idval}`);
            req_op = http_set_request_line(req_op, method, built);
        } else if method == "DELETE" {
            throw "authz-matrix: DELETE is never sent";
        }
        if method == "DELETE" { throw "authz-matrix: DELETE is never sent"; }
        if !atk_read_only(method) && !allow_write {
            unsent.push(method + " (write; add allow-write=1 if the task allows it)");
            continue;
        }
        let name = if op == "" { method + " " + req_target(req_op) } else { op };
        let o1 = atk_send(engine, req_op, "owner");
        let o2 = atk_send(engine, req_op, "owner");
        if o1.status == 0 { unstable = true; cells.push(#{ operation: name, cell: "open", reason: "no response" }); continue; }
        if atk_block(http_body(o1.response)) { blocked = true; cells.push(#{ operation: name, cell: "open", reason: "blocked" }); continue; }
        if !atk_same(o1, o2, "", "") { unstable = true; cells.push(#{ operation: name, cell: "open", reason: "owner baseline unstable" }); continue; }
        if !atk_budget(engine, max) { unsent.push(name + " (cap)"); continue; }

        let anon = http_remove_header(http_remove_header(req_op, "Cookie"), "Authorization");
        let a1 = atk_send(engine, anon, "anon");
        let a2 = atk_send(engine, anon, "anon");
        if a1.status == 0 || !atk_same(a1, a2, "", "") {
            unstable = true; cells.push(#{ operation: name, cell: "open", reason: "anonymous control unstable" }); continue;
        }
        if a1.status < 400 && atk_same(o1, a1, "", "") {
            unstable = true; cells.push(#{ operation: name, cell: "open", reason: "anonymous and owner get the same answer" }); continue;
        }
        // Missing-object control: the same request with a value that does not exist.
        let miss = req_op;
        if point != "" { miss = http_insert(req_op, point, missing); }
        let m1 = atk_send(engine, miss, "missing");
        if m1.status == 0 { unstable = true; cells.push(#{ operation: name, cell: "open", reason: "missing control failed" }); continue; }

        cells.push(#{ operation: name, cell: "own", status: o1.status, anon_status: a1.status, missing_status: m1.status });
        if other.len() > 0 && !atk_budget(engine, max) { unsent.push(name + " other identity (cap)"); continue; }
        if other.len() > 0 {
            let req_other = with_other_headers(req_op, other);
            let x1 = atk_send(engine, req_other, "other identity");
            let x2 = atk_send(engine, req_other, "other identity");
            if x1.status == 0 || x2.status == 0 || !atk_same(x1, x2, "", "") {
                unstable = true; cells.push(#{ operation: name, cell: "open", reason: "other identity unstable" }); continue;
            }
            if x1.status < 400 && !atk_block(http_body(x1.response)) && !refused_body(http_body(x1.response)) && atk_same(x1, o1, "", "") && !atk_same(x1, a1, "", "") && !atk_same(x1, m1, "", "") {
                crossings.push(#{ operation: name, identity: "other", status: x1.status, evidence: atk_short(atk_plain(http_body(x1.response), "", ""), 140) });
                cells.push(#{ operation: name, cell: "leak", identity: "other", status: x1.status });
            } else {
                cells.push(#{ operation: name, cell: "denied", identity: "other", status: x1.status });
            }
        }
        if atk_has(lines, "anon") && !atk_has(lines, "other") {
            // Anonymous is the only second identity; its own leak is the crossing.
            if a1.status < 400 && !atk_block(http_body(a1.response)) && !refused_body(http_body(a1.response)) && atk_same(a1, o1, "", "") && !atk_same(a1, m1, "", "") {
                crossings.push(#{ operation: name, identity: "anon", status: a1.status });
            }
        }
    }
    if unstable && crossings.len() == 0 {
        return finish(engine, "open", "a control was unstable; the boundary was not proven", cells, crossings, unsent, max);
    }
    if crossings.len() > 0 {
        return finish(engine, "confirmed", "another identity received the owner's answer, reproduced twice", cells, crossings, unsent, max);
    }
    let verdict = if blocked { "open" } else { "not_shown" };
    finish(engine, verdict, block_reason(blocked, unstable), cells, crossings, unsent, max);
}

fn handle_response(req, interesting) {}

fn refused_body(body) {
    regex_is_match("(?i)^\\s*\\{?\\s*\"?(error|message|detail)\"?\\s*:\\s*\"?(forbidden|unauthorized|access denied|permission denied|not authorized|not allowed)", body)
        || regex_is_match("(?i)\\b(forbidden|unauthorized|access denied|permission denied|not authorized|not allowed)\\b", atk_short(body, 200))
}

fn point_ids(points) {
    let ids = [];
    for p in points { ids.push(p.id); }
    ids
}

fn req_target(req) {
    let line = req.split("\n")[0];
    line.trim();
    let parts = line.split(" ");
    if parts.len() > 1 { parts[1] } else { "" }
}

fn with_other_headers(req, headers) {
    let out = req;
    let cookies = "";
    for h in headers {
        if h.starts_with("Cookie: ") {
            let c = h.sub_string(8);
            cookies = if cookies == "" { c } else { cookies + "; " + c };
        } else {
            let colon = h.index_of(":");
            if colon > 0 { out = http_set_header(out, h.sub_string(0, colon).trim(), h.sub_string(colon + 1).trim()); }
        }
    }
    if cookies != "" { out = http_set_header(out, "Cookie", cookies); }
    out
}

fn block_reason(blocked, unstable) {
    if blocked { return "the target answered with a filter block page" }
    if unstable { return "no crossing; one control was unstable" }
    "no identity received the owner's answer"
}

fn finish(engine, verdict, reason, cells, crossings, unsent, max) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, sent: engine.state("sent"), max_sent: max,
        cells: cells, crossings: crossings, unsent: unsent, next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: unsent, next: next
    }));
}
