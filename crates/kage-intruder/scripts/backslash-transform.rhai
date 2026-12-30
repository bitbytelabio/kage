// Backslash Powered Scanner transformations: %s is a reflected input. Needs \\ to come back as \; then keeps each of \101 \x41 \u0041 \0 \1 \x0 and 19 special characters that is reflected unexpectedly, labelled "probe => reflection". Payloads are URL-encoded unless base_input is "raw".
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, requests_per_connection: 100, max_queue_size: 0 });
    let lines = atk_lines(target.base_input);
    engine.set_state("point", atk_opt(lines, "point", ""));
    engine.set_state("tail", randstr(2, false));
    send(engine, "b", "");
}

// One verdict line after all callbacks: confirmed when an unexpected reflection was kept.
fn completed(requests) {
    let verdict = if requests.len() > 0 { "confirmed" } else { "not_shown" };
    print(json_encode(#{ verdict: verdict, rows: requests.len(), sent: requests.len(), unsent: [], next: atk_next("verify-sqli", "point=") }));
}
// Queues anchor, two backslashes, a random two-letter tail, the probe and a closing anchor; the label keeps what the callback needs: kind (1 char), anchors (3 and 4 chars), probe.
fn send(engine, kind, probe) {
    let left = randstr(3, false);
    let right = "z" + randstr(3, false);
    let payload = left + "\\\\" + engine.state("tail") + probe + right;
    let point = engine.state("point");
    if point != "" {
        engine.queue(http_insert(target.req, point, payload), (), #{ literal: true, label: kind + left + right + probe });
        return;
    }
    if target.base_input != "raw" { payload = url_encode(payload); }
    engine.queue(target.req, payload, #{ label: kind + left + right + probe });
}
// What followed anchor\<tail> in the response: the reflected probe, "Truncated" past 20 chars, or () without the anchor.
fn reflected(response, left, right, tail) {
    let at = response.index_of(left + "\\" + tail);
    if at < 0 { return (); }
    let window = response.sub_string(at + 6, 20);
    let stop = window.index_of(right);
    if stop < 0 { "Truncated" } else { window.sub_string(0, stop) }
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    let label = req.label;
    let kind = label.sub_string(0, 1);
    let probe = label.sub_string(8);
    let got = reflected(req.response, label.sub_string(1, 3), label.sub_string(4, 4), engine.state("tail"));
    if kind == "b" {
        // Two backslashes coming back as one: the input passes through an unescaping layer.
        if got == () { print("backslash-transform: \\\\ is not reflected as \\"); } else { send(engine, "z", "\\zz"); }
        return;
    }
    if kind == "z" {
        // Does the layer drop the backslash of an unknown escape?
        let consumed = got == "zz";
        engine.set_state("consumed", consumed);
        for p in ["101", "x41", "u0041", "0", "1", "x0"] { send(engine, "d", "\\" + p); }
        for c in ["'", "\"", "{", "}", "(", ")", "[", "]", "$", "`", "/", "@", "#", ";", "%", "&", "|", "^", "?"] {
            send(engine, "c", if consumed { c } else { "\\" + c });
        }
        return;
    }
    let consumed = engine.state("consumed");
    let expected = if probe.starts_with("\\") && consumed { probe.sub_string(1) } else { probe };
    if kind != "f" && got == expected { return; }
    let shown = if got == () { "Reflection disappeared" } else { got };
    req.label = probe + " => " + shown;
    table.add(req);
    // An unexpected result for one form of a character: record the other form too.
    if kind == "c" { send(engine, "f", if consumed { "\\" + probe } else { probe.sub_string(1) }); }
}
