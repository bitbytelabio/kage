// Race with read-back proof: sends copies of the exchange request behind one gate, reads the
// state before and after, and separates a real change from an action that changes nothing.
// base_input: readback=<exchange_id> (resolved into requests[0]) or pass the read-back request in
// requests, optional copies=4 (2..10), allow-write=1. Verdict: confirmed, not_shown or open.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if method == "DELETE" { throw "race-probe: DELETE is never sent"; }
    if !atk_read_only(method) && !atk_has(lines, "allow-write") {
        throw "race-probe: " + method + " changes state; add allow-write=1 to race it";
    }
    if target.reqs.len() == 0 {
        throw "race-probe: pass the read-back request in requests, or base_input readback=<exchange_id>";
    }
    let read_req = target.reqs[0];
    let copies = parse_int(atk_opt(lines, "copies", "4"));
    if copies < 2 { copies = 2; }
    if copies > 10 { copies = 10; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: copies, max_retries_per_request: 0, timeout: 40 });
    if engine.max_gated < 2 { throw "race-probe: this run allows only one request in flight"; }
    if copies > engine.max_gated { copies = engine.max_gated; }
    engine.set_state("sent", 0);
    engine.set_state("req0", req0);
    engine.set_state("read_req", read_req);
    engine.set_state("state_key", atk_opt(lines, "state-key", ""));
    engine.set_state("limit", atk_opt(lines, "limit", ""));
    let before = atk_send(engine, read_req, "read-back before");
    if before.status == 0 { throw "race-probe: the read-back request got no response"; }
    engine.set_state("before_body", atk_mask(http_body(before.response)));
    engine.set_state("before_nums", state_nums(http_body(before.response)));
    engine.set_state("copies", copies);
    engine.set_state("seen", #{ accepted: 0, refused: 0, unclear: 0 });
    for i in 0..copies { engine.queue(req0, (), #{ gate: "race", label: "copy" }); }
    engine.open_gate("race");
}

fn handle_response(req, interesting) {
    table.add(req);
    let engine = req.engine;
    let seen = engine.state("seen");
    let answer = if req.redirects == 0 { race_answer(req.status) } else { "unclear" };
    seen[answer] += 1;
    engine.set_state("seen", seen);
    if seen.accepted + seen.refused + seen.unclear < engine.state("copies") { return; }
    let read_req = engine.state("read_req");
    let after = engine.send(read_req, (), #{ label: "read-back after" });
    table.add(after);
    let before_body = engine.state("before_body");
    let after_body = atk_mask(http_body(after.response));
    let changed = after_body != before_body;
    let after_nums = state_nums(http_body(after.response));

    // Sequential control after the race: refused means the action has its own limit; accepted
    // measures one action's effect (for an action with no own limit).
    let extra = engine.send(engine.state("req0"), (), #{ label: "sequential after race" });
    table.add(extra);
    let extra_answer = if extra.redirects == 0 { race_answer(extra.status) } else { "unclear" };
    let after_seq = engine.send(read_req, (), #{ label: "read-back after sequential" });
    table.add(after_seq);
    let seq_nums = state_nums(http_body(after_seq.response));

    let key = pick_key(engine.state("state_key"), engine.state("before_nums"), after_nums);
    let s0 = num_or_none(engine.state("before_nums"), key);
    let s1 = num_or_none(after_nums, key);
    let s2 = num_or_none(seq_nums, key);
    let numeric = s0 != () && s1 != ();
    let d = if numeric { s1 - s0 } else { 0.0 };
    let e = if numeric && s2 != () { s2 - s1 } else { 0.0 };
    let bound = match_bound(engine.state("limit"), engine.state("before_nums"), key, s0, d);
    let violates = numeric && bound != () && abs(d) > bound + 0.000001;
    let seq_keeps = if bound == () { true } else { abs(e) <= bound + 0.000001 };

    let verdict = "not_shown";
    let reason = "";
    if seen.accepted < 2 {
        reason = "fewer than two copies were accepted; the limit held";
    } else if !changed && !(numeric && d != 0.0) {
        verdict = "open";
        reason = "copies were accepted but the read-back did not change (no visible state delta)";
    } else if extra_answer != "accepted" {
        if numeric && bound != () && !violates {
            verdict = "not_shown";
            reason = "the extra sequential call was refused by the state bound; the concurrent sum stayed within the state before";
        } else if numeric && violates {
            verdict = "confirmed";
            reason = "the concurrent sum of effects exceeds the state before (" + `${s0}` + " -> " + `${s1}` + "), while one sequential action keeps it";
        } else {
            verdict = "confirmed";
            reason = "two or more copies were accepted, the read-back changed, and a sequential call was refused";
        }
    } else {
        // No own limit: the invariant is the sum of effects against the state before.
        if numeric && violates && seq_keeps {
            verdict = "confirmed";
            reason = "sum of effects " + `${d}` + " exceeds the state before " + `${bound}` + " (" + `${s0}` + " -> " + `${s1}` + "), while one sequential action (" + `${e}` + ") keeps it";
        } else if numeric && bound != () && !violates {
            reason = "no own limit; sum of effects " + `${d}` + " stayed within the state before " + `${bound}`;
        } else {
            reason = "no own limit observed; the concurrent change stayed within the sequential effect";
        }
    }
    let next = atk_next("fuzz-params", "list");
    let total = engine.state("sent") + seen.accepted + seen.refused + seen.unclear + 4;
    print(json_encode(#{
        verdict: verdict, reason: reason, accepted: seen.accepted, refused: seen.refused,
        unclear: seen.unclear, readback_changed: changed, run_id: target.run_id,
        state_before: s0, state_after_race: s1, state_after_sequential: s2, sum_of_effects: d,
        sequential_effect: e, bound: bound,
        sent: total, unsent: [], next: next
    }));
}

// Numeric fields of a read-back body: JSON numbers by dotted path, else the first numbers.
fn state_nums(body) {
    let out = #{};
    let root = ();
    let ok = true;
    try { root = json_decode(body); } catch { ok = false; }
    if ok {
        collect_nums(root, "", out);
        if out.keys().len() > 0 { return out; }
    }
    let nums = regex_find_all("-?[0-9]+(?:\\.[0-9]+)?", body);
    for i in 0..nums.len() {
        out[`${i}`] = parse_float(nums[i]);
    }
    out
}

fn collect_nums(v, path, out) {
    let ty = type_of(v);
    if ty == "map" {
        for k in v.keys() {
            let p = if path == "" { k } else { path + "." + k };
            collect_nums(v[k], p, out);
        }
    } else if ty == "array" {
        for i in 0..v.len() {
            let p = if path == "" { `${i}` } else { path + "." + i };
            collect_nums(v[i], p, out);
        }
    } else if ty == "int" || ty == "f64" {
        out[path] = v;
    }
}

fn pick_key(wanted, before, after) {
    if wanted != "" {
        if wanted in after.keys() { return wanted; }
        return wanted;
    }
    let best = "";
    let best_delta = -1.0;
    for k in before.keys() {
        if k in after.keys() {
            let d = abs(after[k] - before[k]);
            if d > best_delta { best_delta = d; best = k; }
        }
    }
    if best == "" && before.keys().len() > 0 { return before.keys()[0]; }
    best
}

fn num_or_none(map, key) {
    if key == "" || !(key in map.keys()) { return (); }
    map[key]
}

fn match_bound(limit, before, key, s0, d) {
    if limit != "" { return parse_float(limit); }
    if s0 == () { return (); }
    if d < 0.0 && s0 > 0.0 { return s0; }
    if d > 0.0 {
        // For an incrementing state (e.g. refunded) use another positive number of the state
        // before as the cap (e.g. the paid amount), when present.
        let cap = ();
        for k in before.keys() {
            if k != key && before[k] > 0.0 && (cap == () || before[k] > cap) { cap = before[k]; }
        }
        if cap != () { return cap; }
    }
    ()
}

fn abs(x) { if x < 0.0 { -x } else { x } }

