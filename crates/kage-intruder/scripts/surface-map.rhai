// Map one stored value: write a marked value through the exchange request, measure baselines
// and a control, then read every route with the owner and an optional second identity, reporting
// where the value is read later. base_input: point=<id>, route=GET /path (repeatable; default the
// exchange request), other-header=Name: value, other-cookie=name=value, allow-write=1.
// Verdict: confirmed, not_shown or open.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if method == "DELETE" { throw "surface-map: DELETE is never sent"; }
    if !atk_read_only(method) && !atk_has(lines, "allow-write") {
        throw "surface-map: " + method + " stores a value; add allow-write=1 if this object is yours";
    }
    let point = atk_point(req0, lines);
    let value = atk_point_value(req0, point);
    if value == () { throw "surface-map: point " + point + " has no value"; }
    if point != "" && atk_whole_doc(value) {
        print(json_encode(#{ verdict: "open", reason: "point " + point + " is the whole GraphQL document; pick an argument point from fuzz-params list (ids like ...>graphql:/field/arg)", sent: 0, unsent: [], next: atk_next("fuzz-params", "list") }));
        return;
    }
    let routes = atk_list(lines, "route");
    if routes.len() == 0 { routes = [method + " " + req_target(req0)]; }
    let other = [];
    for d in lines {
        if d.starts_with("other-header=") { other.push(d.sub_string(13)); }
        if d.starts_with("other-cookie=") { other.push("Cookie: " + d.sub_string(13)); }
    }
    let max = 60;
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let unsent = [];
    let mark = atk_word(11) + "m";
    let marker = atk_word(10) + "x";

    let b1 = atk_send(engine, req0, "baseline");
    let b2 = atk_send(engine, req0, "baseline");
    if b1.status == 0 || b2.status == 0 { return finish(engine, "open", "no response from the endpoint", [], 60); }
    if !atk_same(b1, b2, "", "") { return finish(engine, "open", "baseline differs between identical requests", [], 60); }
    if atk_block(http_body(b1.response)) { return finish(engine, "open", "baseline is a filter block page", [], 60); }
    let w1 = atk_send(engine, http_insert(req0, point, marker), "write marker");
    let w2 = atk_send(engine, http_insert(req0, point, marker), "write marker");
    if w1.status == 0 || w2.status == 0 || atk_block(http_body(w1.response)) {
        return finish(engine, "open", "the write request failed or was blocked", [], 60);
    }
    if w1.status >= 400 {
        return finish(engine, "not_shown", "the write request was refused (status " + w1.status + ")", [], 60);
    }
    let found = [];
    for route in routes {
        let sp = route.index_of(" ");
        if sp < 1 { unsent.push(route + " (bad route)"); continue; }
        let m = route.sub_string(0, sp).to_upper();
        let path = route.sub_string(sp + 1).trim();
        if !atk_origin_path(path) { throw "surface-map: route must stay on the exchange host: " + path; }
        if m == "DELETE" { throw "surface-map: DELETE is never sent"; }
        if !atk_read_only(m) && !atk_has(lines, "allow-write") { unsent.push(route + " (write)"); continue; }
        if !atk_budget(engine, max - 2) { unsent.push(route + " (cap)"); continue; }
        let rreq = http_set_request_line(req0, m, path);
        let r1 = atk_send(engine, rreq, "read owner");
        if r1.status < 400 && http_body(r1.response).contains(marker) {
            found.push(#{ route: route, identity: "owner", status: r1.status, evidence: atk_short(http_body(r1.response), 140) });
            if !atk_budget(engine, max) { unsent.push(route + " confirm"); continue; }
            let r2 = atk_send(engine, rreq, "read owner confirm");
            if !http_body(r2.response).contains(marker) { found.pop(); }
        }
        if other.len() > 0 {
            let oreq = with_other_headers(rreq, other);
            if !atk_budget(engine, max) { unsent.push(route + " other (cap)"); continue; }
            let o1 = atk_send(engine, oreq, "read other");
            if o1.status < 400 && http_body(o1.response).contains(marker) {
                let o2 = atk_send(engine, oreq, "read other confirm");
                if http_body(o2.response).contains(marker) {
                    found.push(#{ route: route, identity: "other", status: o1.status, evidence: atk_short(http_body(o1.response), 140) });
                }
            }
        }
    }
    if found.len() > 0 {
        return finish(engine, "confirmed", "the stored marker is read later at " + atk_join(found, ", "), found, 60);
    }
    finish(engine, "not_shown", "the marker was stored but no route or identity read it back", [], 60);
}

fn handle_response(req, interesting) {}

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

fn req_target(req) {
    let line = req.split("\n")[0];
    line.trim();
    let parts = line.split(" ");
    if parts.len() > 1 { parts[1] } else { "/" }
}

fn finish(engine, verdict, reason, found, max) {
    print(json_encode(#{
        verdict: verdict, reason: reason, found: found, sent: engine.state("sent"),
        max_sent: max, next: atk_next("fuzz-params", "list")
    }));
}
