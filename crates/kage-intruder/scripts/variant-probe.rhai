// Compare two versions of one request (old deploy vs new deploy), send each twice, keep only
// real differences (status, security headers, JSON keys/types, HTML form inputs and script
// paths) and map each to the class test. base_input: new-exchange_id=<id> (resolved into
// requests[0]) or pass the new request in requests. Verdict: confirmed (security-relevant change
// needs a class test), not_shown (identical) or open (unstable baseline).
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let old_req = atk_apply_hdrs(target.req, lines);
    if target.reqs.len() == 0 { throw "variant-probe: pass the new request in requests, or base_input new-exchange_id=<id>"; }
    let new_req = target.reqs[0];
    let old_host = http_header(old_req, "Host");
    let new_host = http_header(new_req, "Host");
    let new_base = atk_opt(lines, "new-base-url", "");
    if new_base == "" && old_host != () && new_host != () && `${old_host}` != `${new_host}` {
        let scheme = if target.endpoint.starts_with("https://") { "https" } else { "http" };
        new_base = scheme + "://" + `${new_host}`;
    }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    let engine_new = if new_base == "" { engine } else {
        request_engine(#{ endpoint: new_base, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 })
    };
    engine.set_state("sent", 0);
    engine_new.set_state("sent", 0);
    let old1 = atk_send(engine, old_req, "old");
    let old2 = atk_send(engine, old_req, "old");
    let new1 = atk_send(engine_new, new_req, "new");
    let new2 = atk_send(engine_new, new_req, "new");
    if new_base != "" { engine.set_state("sent", engine.state("sent") + engine_new.state("sent")); }
    if old1.status == 0 || new1.status == 0 { return finish(engine, "open", "no response from one version", [], 20); }
    if atk_block(http_body(old1.response)) || atk_block(http_body(new1.response)) {
        return finish(engine, "open", "a version answered with a filter block page", [], 20);
    }
    if !atk_same(old1, old2, "", "") || !atk_same(new1, new2, "", "") {
        return finish(engine, "open", "a version's baseline changed between two identical requests", [], 20);
    }
    let changes = [];
    if old1.status != new1.status { changes.push(#{ change: "status", old: old1.status, "new": new1.status, test: "http-methods/redirect" }); }
    for h in ["Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy", "Set-Cookie"] {
        let a = atk_header(old1.response, h);
        let b = atk_header(new1.response, h);
        if h == "Set-Cookie" { a = cookie_names(old1.response); b = cookie_names(new1.response); }
        if atk_plain(a, "", "") != atk_plain(b, "", "") { changes.push(#{ change: "header " + h, old: atk_short(a, 80), "new": atk_short(b, 80), test: class_for_header(h) }); }
    }
    let old_keys = json_keys(http_body(old1.response));
    let new_keys = json_keys(http_body(new1.response));
    if old_keys != () && new_keys != () {
        for k in new_keys {
            if !(k in old_keys) { changes.push(#{ change: "json key " + k, old: "", "new": k, test: "bind-field/body-contract" }); }
        }
        for k in old_keys {
            if !(k in new_keys) { changes.push(#{ change: "json key removed " + k, old: k, "new": "", test: "body-contract" }); }
        }
    } else {
        let of = html_features(http_body(old1.response));
        let nf = html_features(http_body(new1.response));
        for f in nf {
            if !(f in of) { changes.push(#{ change: "html " + f, old: "", "new": f, test: class_for_html(f) }); }
        }
        for f in of {
            if !(f in nf) { changes.push(#{ change: "html removed " + f, old: f, "new": "", test: "body-contract" }); }
        }
    }
    if changes.len() > 0 {
        return finish(engine, "confirmed", changes.len() + " difference(s) between old and new; run the class test on each", changes, 20);
    }
    finish(engine, "not_shown", "old and new versions answer alike", [], 20);
}

fn handle_response(req, interesting) {}

fn cookie_names(response) {
    let jar = http_response_cookies(response);
    let names = jar.keys();
    names.sort();
    atk_join(names, ",")
}

fn class_for_header(h) {
    if h.contains("Content-Security-Policy") || h.contains("X-Frame-Options") || h.contains("Referrer-Policy") { return "client-probe"; }
    if h.contains("Strict-Transport") { return "readers kind=host"; }
    if h.contains("Set-Cookie") { return "auth-probe"; }
    "client-probe"
}

fn json_keys(body) {
    let root = ();
    try { root = json_decode(body); } catch { return (); }
    if type_of(root) != "map" { return (); }
    let out = [];
    flatten_keys(root, "", out);
    out
}

fn flatten_keys(v, path, out) {
    if type_of(v) == "map" {
        for k in v.keys() {
            let p = if path == "" { k } else { path + "." + k };
            out.push(p);
            flatten_keys(v[k], p, out);
        }
    } else if type_of(v) == "array" {
        for i in 0..v.len() {
            let p = path + "." + i;
            out.push(p);
            flatten_keys(v[i], p, out);
        }
    }
}

fn html_features(body) {
    let out = [];
    if !body.contains("<") { return out; }
    for m in regex_captures_all("(?i)<input[^>]+name=[\"']?([^\"' >]+)", body) { out.push("input:" + `${m[1]}`); }
    for m in regex_captures_all("(?i)<script[^>]+src=[\"']([^\"']+)", body) { out.push("script:" + `${m[1]}`); }
    for m in regex_captures_all("(?i)<form[^>]+action=[\"']([^\"']+)", body) { out.push("form:" + `${m[1]}`); }
    out
}

fn class_for_html(f) {
    if f.starts_with("input:") { return "bind-field/body-contract"; }
    if f.starts_with("script:") { return "client-probe"; }
    "client-probe"
}

fn finish(engine, verdict, reason, changes, max) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, changes: changes, sent: engine.state("sent"),
        max_sent: max, unsent: [], next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: [], next: next
    }));
}
