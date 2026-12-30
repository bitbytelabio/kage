// Where a server-side request reaches: scheme, port, redirect and echo, with refused and
// baseline controls. base_input: point=<id> (the URL value), optional ports=80,443,8080,8000,
// 3000,6379,9200,11211,27017, schemes=http,https,file, control-url=, echo-url=, internal-host=,
// closed-port=1, max-requests=30, allow-write=1. Verdict: confirmed, not_shown or open.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if !atk_read_ok(req0, lines) && !atk_has(lines, "allow-write") {
        throw "reach-map: " + method + " would change state; only read methods are sent";
    }
    let point = atk_point(req0, lines);
    let value = atk_point_value(req0, point);
    if value == () { throw "reach-map: point " + point + " has no value"; }
    if point != "" && atk_whole_doc(value) {
        print(json_encode(#{ verdict: "open", reason: "point " + point + " is the whole GraphQL document; pick an argument point from fuzz-params list (ids like ...>graphql:/field/arg)", sent: 0, unsent: [], next: atk_next("fuzz-params", "list") }));
        return;
    }
    let max = parse_int(atk_opt(lines, "max-requests", "30"));
    if max > 30 { max = 30; }
    let internal = atk_opt(lines, "internal-host", "127.0.0.1");
    let closed = atk_opt(lines, "closed-port", "1");
    let ports = atk_opt(lines, "ports", "80,443,8080,8000,3000,6379,9200,11211,27017").split(",");
    let schemes = atk_opt(lines, "schemes", "http,https,file").split(",");
    let control_url = atk_opt(lines, "control-url", target.endpoint + "/");
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let unsent = [];

    // Controls: the known good URL twice, then the refused closed port.
    let c1 = send_url(engine, req0, point, control_url);
    let c2 = send_url(engine, req0, point, control_url);
    if c1.status == 0 || c2.status == 0 { return finish(engine, "open", "no response from the endpoint", [], []); }
    if atk_block(http_body(c1.response)) { return finish(engine, "open", "baseline is a filter block page", [], []); }
    if !same_answer(c1, c2, control_url) { return finish(engine, "open", "control URL answer changed between two requests", [], []); }
    let refused = send_url(engine, req0, point, "http://" + internal + ":" + closed + "/");
    let refused_sig = sig_of(refused, "http://" + internal + ":" + closed + "/");

    let found = [];
    let open_ports = [];
    // One probe per scheme and port against the internal host; only a difference from the
    // refused control is confirmed twice, and a response must carry fetched content, not the
    // URL we sent.
    let targets = [];
    for s in schemes {
        if s == "file" {
            targets.push("file://" + atk_opt(lines, "file-target", "/etc/hostname"));
            continue;
        }
        for p in ports {
            targets.push(s + "://" + internal + ":" + p + "/");
        }
    }
    let budget_hit = false;
    for u in targets {
        if !atk_budget(engine, max) { unsent.push(u); budget_hit = true; continue; }
        let r = send_url(engine, req0, point, u);
        let sig = sig_of(r, u);
        if r.status == 0 || r.status >= 400 || sig == refused_sig || atk_block(http_body(r.response)) { continue; }
        if same_answer(r, c1, u) || same_answer(r, c2, u) { continue; }
        if content_is_echo(r, u) { continue; }
        let r2 = send_url(engine, req0, point, u);
        if r2.status == 0 || r2.status >= 400 || sig_of(r2, u) != sig || atk_block(http_body(r2.response)) { continue; }
        if content_is_echo(r2, u) { continue; }
        found.push(#{ target: u, status: r.status, excerpt: atk_short(atk_plain(http_body(r.response), u, ""), 160) });
        if u.starts_with("http://" + internal + ":") || u.starts_with("https://" + internal + ":") {
            let after = u.split(":")[2];
            let port = after.split("/")[0];
            if !(port in open_ports) { open_ports.push(port); }
        }
    }
    // A port that disagreed with the refused control is an open port, even without content.
    let verdict = if found.len() > 0 { "confirmed" } else { "not_shown" };
    let reason = if found.len() > 0 {
        "an internal target returned content the refused control and baseline did not"
    } else if budget_hit {
        "request cap reached before every scheme/port form was sent"
    } else { "every target answered like the refused control or the baseline" };
    let next = if verdict == "confirmed" {
        atk_next("check-use", "point=" + point)
    } else { atk_next("fuzz-params", "list") };
    print(json_encode(#{
        verdict: verdict, reason: reason, internal_host: internal, open_ports: open_ports,
        found: found, sent: engine.state("sent"), max_sent: max, unsent: unsent, next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: unsent, next: next
    }));
}

fn handle_response(req, interesting) {}

fn send_url(engine, req0, point, url) {
    atk_send(engine, http_insert(req0, point, url), atk_short(url, 60));
}

fn sig_of(r, url) {
    if r.status == 0 { return "0"; }
    `${r.status}|` + atk_plain(http_body(r.response), url, "")
}

fn same_answer(a, b, url) {
    a.status == b.status && sig_of(a, url) == sig_of(b, url)
}

// An answer that only repeats the URL we sent (validator/echo) proves nothing.
fn content_is_echo(r, url) {
    let body = http_body(r.response);
    let echoed = body.contains(url) || body.contains(url_encode(url));
    let cleaned = body;
    cleaned.replace(url, "");
    cleaned.replace(url_encode(url), "");
    let stripped = atk_mask(cleaned).trim();
    if stripped == "" { return true; }
    if echoed && stripped.len() < 120 { return true; }
    if regex_is_match("(?i)only https?|only http|unsupported scheme|invalid scheme|scheme is not allowed", stripped) { return true; }
    false
}

fn finish(engine, verdict, reason, unsent, extra) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, sent: engine.state("sent"), unsent: unsent,
        next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: unsent, next: next
    }));
}
