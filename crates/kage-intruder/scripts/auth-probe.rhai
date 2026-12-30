// Session and token probe: acceptance controls against the valid credential, revocation after a
// request, and single-use replay. base_input: optional after=METHOD /path,
// single-use=METHOD /path, single-use-value=<token>, after-header=Name: value,
// max-requests=30, allow-write=1. Verdict: confirmed, not_shown or open. One host only.
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if method == "DELETE" { throw "auth-probe: DELETE is never sent"; }
    if !atk_read_only(method) && !atk_has(lines, "allow-write") {
        throw "auth-probe: " + method + " changes state; add allow-write=1";
    }
    let max = parse_int(atk_opt(lines, "max-requests", "30"));
    if max > 30 { max = 30; }
    let cred_headers = credential_header_names(req0);
    if cred_headers.len() == 0 { throw "auth-probe: the exchange carries no Cookie or Authorization header"; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let findings = [];
    let unsent = [];
    let unstable = false;

    let v1 = atk_send(engine, req0, "valid baseline");
    let v2 = atk_send(engine, req0, "valid baseline");
    if v1.status == 0 || v2.status == 0 { return finish(engine, "open", "no response from the endpoint", findings, unsent, max); }
    if atk_block(http_body(v1.response)) { return finish(engine, "open", "baseline is a filter block page", findings, unsent, max); }
    if !atk_same(v1, v2, "", "") { return finish(engine, "open", "baseline changes between identical requests", findings, unsent, max); }
    if v1.status >= 400 { return finish(engine, "not_shown", "the valid credential is not accepted (status " + v1.status + ")", findings, unsent, max); }

    let anon_req = req0;
    for h in cred_headers { anon_req = http_remove_header(anon_req, h); }
    let a1 = atk_send(engine, anon_req, "anonymous control");
    let a2 = atk_send(engine, anon_req, "anonymous control");
    if a1.status == 0 || !atk_same(a1, a2, "", "") {
        return finish(engine, "open", "anonymous control is unstable", findings, unsent, max);
    }
    if a1.status < 400 && atk_same(a1, v1, "", "") {
        return finish(engine, "not_shown", "the endpoint answers the anonymous control like the valid credential (public endpoint)", findings, unsent, max);
    }
    let anon_refused = a1.status >= 400 || !atk_same(a1, v1, "", "");

    // Garbage and a middle-character-tampered credential are accepted only if the endpoint
    // treats them like the valid credential while refusing anonymous.
    for kind in ["garbage", "tampered"] {
        if !atk_budget(engine, max - 3) { unsent.push(kind + " credential"); continue; }
        let r = if kind == "garbage" { with_garbage(req0, cred_headers) } else { with_tampered(req0, cred_headers) };
        let r1 = atk_send(engine, r, kind + " credential");
        let r2 = atk_send(engine, r, kind + " credential");
        if r1.status == 0 || r2.status == 0 || !atk_same(r1, r2, "", "") { unstable = true; continue; }
        if r1.status < 400 && !atk_block(http_body(r1.response)) && atk_same(r1, v1, "", "") && anon_refused {
            findings.push(#{ check: kind + "_credential_accepted", status: r1.status, evidence: atk_short(atk_plain(http_body(r1.response), "", ""), 140) });
        }
    }

    let after = atk_opt(lines, "after", "");
    if after != "" {
        let ar = parse_op(req0, after);
        if ar == () { unsent.push("after request (bad operation)"); }
        else {
            if !atk_read_only(atk_req_method(ar)) && !atk_has(lines, "allow-write") {
                unsent.push("after request (write; allow-write=1)");
            } else if atk_budget(engine, max - 2) {
                atk_send(engine, ar, "after request");
                let v3 = atk_send(engine, req0, "valid after");
                if v3.status < 400 && atk_same(v3, v1, "", "") && anon_refused {
                    findings.push(#{ check: "credential_still_accepted_after_" + after, status: v3.status });
                }
            }
        }
    }

    let single = atk_opt(lines, "single-use", "");
    if single != "" {
        let token = atk_opt(lines, "single-use-value", "");
        if token == "" { unsent.push("single-use (no single-use-value)"); }
        else if atk_budget(engine, max - 3) {
            let sr = parse_op(req0, single);
            let point = first_usable_point(sr, token);
            if point == "" { unsent.push("single-use (no insertion point in request)"); }
            else {
                let req_s = http_insert(sr, point, token);
                let s1 = atk_send(engine, req_s, "single-use first");
                let s2 = atk_send(engine, req_s, "single-use second");
                let bad = http_insert(sr, point, atk_word(9));
                let ctrl = atk_send(engine, bad, "single-use bad control");
                let reusable = s2.status < 400 && !atk_block(http_body(s2.response))
                    && !regex_is_match("(?i)already (used|redeemed|accepted|consumed)|token (used|expired|invalid)|used already", atk_plain(http_body(s2.response), token, ""));
                if s1.status == 0 || s2.status == 0 || !atk_same(s1, s2, "", "") { unstable = true; }
                else if s1.status < 400 && reusable
                    && atk_same(s1, s2, token, token) && !atk_same(ctrl, s1, "", "") && ctrl.status >= 400 {
                    findings.push(#{ check: "single_use_token_accepted_twice", status: s2.status, evidence: atk_short(atk_plain(http_body(s2.response), token, ""), 140) });
                }
            }
        } else { unsent.push("single-use (cap)"); }
    }
    if findings.len() > 0 {
        return finish(engine, "confirmed", "the control credential was accepted where anonymous is refused, reproduced twice", findings, unsent, max);
    }
    let verdict = if unstable { "open" } else { "not_shown" };
    let reason = if unstable { "a probe answer was unstable" } else { "no credential, revocation or single-use weakness was reproduced" };
    finish(engine, verdict, reason, findings, unsent, max);
}

fn handle_response(req, interesting) {}

fn credential_header_names(req) {
    let out = [];
    for h in ["Cookie", "Authorization"] {
        if http_header(req, h) != () { out.push(h); }
    }
    out
}

fn with_garbage(req, names) {
    let out = req;
    for h in names {
        out = http_set_header(out, h, if h == "Cookie" { "sid=" + atk_word(12) } else { "Bearer " + atk_word(12) });
    }
    out
}

fn with_tampered(req, names) {
    let out = req;
    for h in names {
        let v = http_header(req, h);
        if v != () {
            let s = `${v}`;
            if s.len() > 3 {
                let i = s.len() / 2;
                let c = s.sub_string(i, 1);
                let flip = if c == "a" { "b" } else { "a" };
                out = http_set_header(out, h, s.sub_string(0, i) + flip + s.sub_string(i + 1));
            }
        }
    }
    out
}

fn parse_op(req0, op) {
    let sp = op.index_of(" ");
    if sp < 1 { return (); }
    let method = op.sub_string(0, sp).to_upper();
    let path = op.sub_string(sp + 1).trim();
    if !atk_origin_path(path) { throw "auth-probe: operation must stay on the exchange host: " + path; }
    if method == "DELETE" { throw "auth-probe: DELETE is never sent"; }
    http_set_request_line(req0, method, path)
}

fn first_usable_point(req, token) {
    let points = http_insertion_points(req);
    for p in points {
        if p.value == token { return p.id; }
    }
    if points.len() == 1 { return points[0].id; }
    ""
}

fn finish(engine, verdict, reason, findings, unsent, max) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, findings: findings, sent: engine.state("sent"),
        max_sent: max, unsent: unsent, next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: unsent, next: next
    }));
}
