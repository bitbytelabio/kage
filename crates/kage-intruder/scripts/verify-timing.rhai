// Delay-model timing check: base_input line 1 is the insertion value with {delay} (seconds) or {delay_ms}, line 2 "point=<id>" of target.req (as fuzz-params lists it), optional "delay_ms=2000" (200-5000). Sends a warm-up and a zero-delay control, 3 pairs at d then 2 at 2d (re-sending slow controls, at most 6 extra), measures gains against median neighbour controls and prints one JSON verdict line last.
fn queue_requests(target, wordlists) {
    let lines = [];
    for raw in target.base_input.split("\n") {
        let line = raw;
        line.trim();
        lines.push(line);
    }
    if lines.len() < 2 { throw "verify-timing: base_input needs the value line then point=<id>"; }
    let value_tpl = lines[0];
    let point = "";
    let delay_ms = 2000;
    for i in 1..lines.len() {
        let line = lines[i];
        if line == "" { continue; }
        if line.starts_with("point=") {
            point = line.sub_string(6);
            point.trim();
        } else if line.starts_with("delay_ms=") {
            delay_ms = parse_int(line.sub_string(9));
        }
    }
    if value_tpl == "" { throw "verify-timing: base_input line 1 is the insertion value"; }
    let uses_seconds = value_tpl.contains("{delay}");
    let uses_ms = value_tpl.contains("{delay_ms}");
    if !uses_seconds && !uses_ms { throw "verify-timing: base_input line 1 needs {delay} or {delay_ms}"; }
    if point == "" { throw "verify-timing: base_input line 2 must be point=<id>"; }
    if delay_ms < 200 || delay_ms > 5000 { throw "verify-timing: delay_ms must be 200-5000"; }
    if uses_seconds && delay_ms % 1000 != 0 { throw "verify-timing: delay_ms must be a multiple of 1000 with {delay}"; }
    let known = false;
    for p in http_insertion_points(target.req) { if p.id == point { known = true; } }
    if !known { throw "verify-timing: unknown insertion point " + point; }

    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    engine.set_state("value", value_tpl);
    engine.set_state("point", point);
    engine.set_state("seconds", uses_seconds);

    let d = delay_ms * 1000;
    let threshold = d * 4 / 5;
    let seq = [];
    let controls = [];
    let probe_rows = [];
    let outcome = "";
    let stopped = false;
    let early_count = 0;
    let qualifying = 0;
    let extra = 0;
    let last_control = -1;
    let base_status = 0;
    let base_body = "";

    let warm = send_delay(engine, 0, "warm-up");
    warm.label = "warm-up";
    table.add(warm);
    if warm.status == 0 {
        outcome = "inconclusive";
    } else {
        base_status = warm.status;
        base_body = http_body(warm.response);
    }

    if outcome == "" {
        let c0 = send_delay(engine, 0, "control");
        if c0.status == 0 {
            c0.label = "inconclusive";
            table.add(c0);
            outcome = "inconclusive";
        } else if is_blocked(c0.status, http_body(c0.response), base_status, base_body) {
            c0.label = "filtered";
            table.add(c0);
            outcome = "filtered";
        } else {
            base_status = c0.status;
            base_body = http_body(c0.response);
            c0.label = "control";
            table.add(c0);
            seq.push(#{ kind: "control", t: c0.time });
            controls.push(c0.time);
            last_control = c0.time;
        }
    }

    if outcome == "" {
        for round in 0..5 {
            if outcome != "" { break; }
            let ms = if round < 3 { delay_ms } else { delay_ms * 2 };
            let dd = ms * 1000;
            let p = send_delay(engine, ms, "probe");
            if p.status == 0 {
                p.label = "inconclusive";
                table.add(p);
                outcome = "inconclusive";
                break;
            }
            if is_blocked(p.status, http_body(p.response), base_status, base_body) {
                p.label = "filtered";
                table.add(p);
                outcome = "filtered";
                break;
            }
            p.label = "probe";
            table.add(p);
            probe_rows.push(p);
            seq.push(#{ kind: "probe", t: p.time, d: dd });

            let c = send_delay(engine, 0, "control");
            if c.status == 0 {
                c.label = "inconclusive";
                table.add(c);
                outcome = "inconclusive";
                break;
            }
            if is_blocked(c.status, http_body(c.response), base_status, base_body) {
                c.label = "filtered";
                table.add(c);
                outcome = "filtered";
                break;
            }
            c.label = "control";
            table.add(c);
            let ct = c.time;
            while last_control >= 0 && extra < 6 && ct > last_control + d / 2 {
                let again = send_delay(engine, 0, "control");
                extra += 1;
                if again.status == 0 {
                    again.label = "inconclusive";
                    table.add(again);
                    outcome = "inconclusive";
                    break;
                }
                if is_blocked(again.status, http_body(again.response), base_status, base_body) {
                    again.label = "filtered";
                    table.add(again);
                    outcome = "filtered";
                    break;
                }
                again.label = "control";
                table.add(again);
                if again.time < ct { ct = again.time; }
            }
            if outcome != "" { break; }
            controls.push(ct);
            last_control = ct;
            seq.push(#{ kind: "control", t: ct });

            let pi = seq.len() - 2;
            let g = gain_at(seq, pi);
            let early = seq[pi].t < threshold;
            if early || g < threshold {
                qualifying += 1;
                if early { early_count += 1; }
                if qualifying >= 2 {
                    stopped = true;
                    break;
                }
            }
        }
    }

    let detectable_us = detectable(controls);
    let mut_gains = [];
    let mut_gains2 = [];
    for i in 0..seq.len() {
        if seq[i].kind == "probe" {
            let g = gain_at(seq, i);
            if seq[i].d == d { mut_gains.push(g); } else { mut_gains2.push(g); }
        }
    }
    let gain_d = median(mut_gains);
    let gain_2d = median(mut_gains2);

    if outcome == "" {
        if stopped {
            if detectable_us >= threshold && early_count < 2 {
                outcome = "noisy";
            } else {
                outcome = "not_delayed";
            }
        } else if detectable_us >= threshold {
            outcome = "noisy";
        } else if mut_gains.len() == 0 || minimum(mut_gains) < threshold {
            outcome = "inconclusive";
        } else if mut_gains2.len() == 0 {
            outcome = "inconclusive";
        } else if gain_2d * 10 < gain_d * 16 || gain_2d * 10 > gain_d * 25 {
            outcome = "inconclusive";
        } else {
            outcome = "confirmed";
        }
    }
    for p in probe_rows { p.label = outcome; }

    let verdict = `{"verdict":"${outcome}","gain_ms":${to_ms(gain_d)},"gain_double_ms":${to_ms(gain_2d)},"control_ms":${to_ms(median(controls))},"detectable_ms":${to_ms(detectable_us)},"sent":${engine.state("sent")}}`;
    print(verdict);
}

fn handle_response(req, interesting) {}

fn send_delay(engine, ms, label) {
    let v = engine.state("value");
    if engine.state("seconds") {
        v.replace("{delay}", `${ms / 1000}`);
    } else {
        v.replace("{delay_ms}", `${ms}`);
    }
    let req = http_insert(target.req, engine.state("point"), v);
    let r = engine.send(req, (), #{ literal: true, label: label });
    engine.set_state("sent", engine.state("sent") + 1);
    r
}

fn to_ms(us) {
    if us >= 0 { return (us + 500) / 1000; }
    -((-us + 500) / 1000)
}

fn median(vals) {
    if vals.len() == 0 { return 0; }
    let a = vals;
    a.sort();
    let n = a.len();
    if n % 2 == 1 { return a[n / 2]; }
    (a[n / 2 - 1] + a[n / 2]) / 2
}

fn minimum(vals) {
    let m = vals[0];
    for v in vals { if v < m { m = v; } }
    m
}

fn gain_at(seq, idx) {
    let before = [];
    let i = idx - 1;
    while i >= 0 && before.len() < 2 {
        if seq[i].kind == "control" { before.push(seq[i].t); }
        i -= 1;
    }
    let after = [];
    let j = idx + 1;
    while j < seq.len() && after.len() < 2 {
        if seq[j].kind == "control" { after.push(seq[j].t); }
        j += 1;
    }
    let k = before.len();
    if after.len() < k { k = after.len(); }
    if k == 0 { return 0; }
    let vals = [];
    for a in 0..k { vals.push(before[a]); }
    for a in 0..k { vals.push(after[a]); }
    seq[idx].t - median(vals)
}

fn detectable(controls) {
    let maxd = 0;
    if controls.len() >= 3 {
        for i in 1..(controls.len() - 1) {
            let mid = (controls[i - 1] + controls[i + 1]) / 2;
            let diff = controls[i] - mid;
            if diff < 0 { diff = -diff; }
            if diff > maxd { maxd = diff; }
        }
    }
    let d = maxd * 2;
    if d < 20000 { d = 20000; }
    d
}

fn is_blocked(status, body, base_status, base_body) {
    let statuses = [403, 406, 418, 429, 451, 501, 999];
    if (status in statuses) && status != base_status { return true; }
    let re = "(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected";
    regex_is_match(re, body) && !regex_is_match(re, base_body)
}
