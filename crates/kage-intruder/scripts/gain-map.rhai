// What a new credential reaches: every route is measured with the old identity twice, an
// invalid credential control, and the new credential; only a route that differs from both
// controls is a confirmed new capability. base_input: new-header=Name: value (repeatable),
// old-header=Name: value, route=METHOD /path (repeatable), max-requests=60, allow-write=1.
// Credentials are never printed. Verdict: confirmed, not_shown or open. One host only.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = target.req;
    let new_headers = atk_list(lines, "new-header");
    if new_headers.len() == 0 { throw "gain-map: base_input needs new-header=Name: value"; }
    let old_headers = atk_list(lines, "old-header");
    let routes = atk_list(lines, "route");
    if routes.len() == 0 {
        let line = req0.split("\n")[0];
        let parts = line.trim().split(" ");
        routes = [parts[0] + " " + parts[1]];
    }
    let max = parse_int(atk_opt(lines, "max-requests", "60"));
    if max > 60 { max = 60; }
    let allow_write = atk_has(lines, "allow-write");
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let opened = [];
    let checked = [];
    let unsent = [];
    let bad = [];
    for route in routes {
        let sp = route.index_of(" ");
        if sp < 1 { throw "gain-map: route must be METHOD /path, got " + route; }
        let method = route.sub_string(0, sp).to_upper();
        let path = route.sub_string(sp + 1).trim();
        if !atk_origin_path(path) { throw "gain-map: route must stay on the exchange host: " + path; }
        if method == "DELETE" { throw "gain-map: DELETE is never sent"; }
        if !atk_read_only(method) && !allow_write {
            unsent.push(route + " (write; add allow-write=1)");
            continue;
        }
        let base = http_set_request_line(req0, method, path);
        let old_req = with_headers(base, old_headers);
        let new_req = with_headers(base, new_headers);
        let invalid_req = with_headers(base, invalid_headers(new_headers));
        if !atk_budget(engine, max - 4) { unsent.push(route + " (cap)"); continue; }
        let o1 = atk_send(engine, old_req, "old");
        let o2 = atk_send(engine, old_req, "old");
        let iv = atk_send(engine, invalid_req, "invalid");
        let n1 = atk_send(engine, new_req, "new");
        if o1.status == 0 || n1.status == 0 { bad.push(route); continue; }
        if atk_block(http_body(n1.response)) { bad.push(route); continue; }
        if !atk_same(o1, o2, "", "") {
            bad.push(route);
            continue;
        }
        let differs = !atk_same(n1, o1, "", "") && !atk_same(n1, iv, "", "");
        let succeeds = n1.status < 400 && http_body(n1.response).trim() != "" && !atk_block(http_body(n1.response));
        if differs && succeeds {
            if atk_budget(engine, max) {
                let n2 = atk_send(engine, new_req, "new confirm");
                if !atk_same(n2, o1, "", "") && !atk_same(n2, iv, "", "") && n2.status < 400 && n2.status == n1.status {
                    opened.push(#{ route: route, status: n1.status, evidence: atk_short(atk_plain(http_body(n1.response), "", ""), 140) });
                    checked.push(#{ route: route, result: "opened" });
                } else { bad.push(route); }
            } else { unsent.push(route + " confirm (cap)"); }
        } else {
            checked.push(#{ route: route, result: "same_as_old_or_invalid" });
        }
    }
    let verdict = if opened.len() > 0 { "confirmed" } else if bad.len() > 0 && checked.len() == 0 { "open" } else { "not_shown" };
    let reason = if verdict == "confirmed" { "the new credential reaches routes the old and invalid controls do not" }
        else if verdict == "open" { "baseline or invalid credential control was unstable" }
        else { "no route differed from the old identity and invalid control" };
    print(json_encode(#{
        verdict: verdict, reason: reason, opened: opened, checked: checked,
        header_names: header_names(new_headers), sent: engine.state("sent"), max_sent: max,
        unsent: unsent, next: atk_next("check-use", "") }));
}

fn handle_response(req, interesting) {}

fn with_headers(req, headers) {
    let out = req;
    for h in headers {
        let colon = h.index_of(":");
        if colon > 0 {
            let name = h.sub_string(0, colon).trim();
            let val = h.sub_string(colon + 1).trim();
            if name.to_lower() == "cookie" {
                let cur = http_header(out, "Cookie");
                out = http_set_header(out, name, if cur == () { val } else { cur + "; " + val });
            } else {
                out = http_set_header(out, name, val);
            }
        }
    }
    out
}

fn invalid_headers(headers) {
    let out = [];
    for h in headers {
        let colon = h.index_of(":");
        let name = h.sub_string(0, colon).trim();
        let val = h.sub_string(colon + 1).trim();
        out.push(name + ": " + flip_middle(val));
    }
    out
}

fn flip_middle(v) {
    if v.len() < 2 { return v + "x"; }
    let i = v.len() / 2;
    let c = v.sub_string(i, 1);
    let repl = if c == "a" { "b" } else { "a" };
    v.sub_string(0, i) + repl + v.sub_string(i + 1)
}

fn header_names(headers) {
    let out = [];
    for h in headers {
        let colon = h.index_of(":");
        if colon > 0 { out.push(h.sub_string(0, colon).trim()); }
    }
    out
}
