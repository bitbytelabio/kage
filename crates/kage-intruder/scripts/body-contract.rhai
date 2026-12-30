// Body contract: from the JSON object in target.req (base_input: object=user or object=items.0, fields=a,b, candidates=role,is_admin with at most 15 candidates) find which fields are required, which are type-validated, and which candidate fields are recognized, ignored or rejected. Sends a baseline twice (thrice if its status changes), compares response leaves with dynamic values normalized, keeps 60 requests with a final baseline as the last, logs unsent work as "not checked: ...", and prints one JSON verdict line last.
fn queue_requests(target, wordlists) {
    if target.req.starts_with("DELETE ") { throw "body-contract: target.req must not be DELETE"; }
    let original = target.req;
    let body = http_body(original);
    let root = ();
    try { root = json_decode(body); } catch { throw "body-contract: target.req body is not JSON"; }
    let object_path = "";
    let fields_opt = "";
    let candidates = [];
    for raw in target.base_input.split("\n") {
        let line = raw;
        line.trim();
        if line == "" { continue; }
        if line.starts_with("object=") { object_path = line.sub_string(7); }
        else if line.starts_with("fields=") { fields_opt = line.sub_string(7); }
        else if line.starts_with("candidates=") {
            for c in line.sub_string(11).split(",") {
                let n = c;
                n.trim();
                if n != "" { candidates.push(n); }
            }
        }
    }
    if candidates.len() > 15 { throw "body-contract: base_input has more than 15 candidates"; }
    let segs = [];
    if object_path != "" {
        for s in object_path.split(".") {
            let x = s;
            x.trim();
            segs.push(x);
        }
    }
    let obj = object_at(root, segs);
    if type_of(obj) != "map" { throw "body-contract: the object " + object_path + " is missing"; }
    let all_fields = obj.keys();
    let fields = [];
    if fields_opt != "" {
        for f in fields_opt.split(",") {
            let n = f;
            n.trim();
            if n != "" { fields.push(n); }
        }
    } else {
        fields = all_fields;
    }
    for c in candidates {
        if c in all_fields { throw "body-contract: candidate " + c + " is already a field"; }
    }

    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0 });
    engine.set_state("sent", 0);

    let b1 = send1(engine, original, "BASELINE");
    b1.label = "BASELINE";
    table.add(b1);
    let b2 = send1(engine, original, "BASELINE");
    b2.label = "BASELINE";
    table.add(b2);
    let baseline = b2;
    if b1.status != b2.status {
        let b3 = send1(engine, original, "BASELINE");
        b3.label = "BASELINE";
        table.add(b3);
        baseline = b3;
        if b2.status != b3.status { throw "body-contract: baseline status keeps changing"; }
    }
    if baseline.status >= 500 { throw "body-contract: baseline failed with status " + baseline.status; }
    let base = prepare_base(b1, b2, baseline);

    let required = [];
    let not_required = [];
    let typed = [];
    let recognized = [];
    let ignored = [];
    let rejected = [];
    let unclear = [];

    // 1. Each field removed.
    for f in fields {
        if !(f in obj.keys()) { missing("field " + f); continue; }
        if !budget(engine) { missing("field " + f); continue; }
        let m = without_field(obj, f);
        let r = send1(engine, json_req(original, root, segs, m), "field " + f);
        let o = outcome(r, base, f, "");
        if o == "rejected" {
            r.label = "REQUIRED";
            required.push(f);
        } else if o == "accepted" {
            r.label = "NOT_REQUIRED";
            not_required.push(f);
        } else {
            r.label = "UNCLEAR";
            unclear.push(f);
        }
        table.add(r);
    }

    // 2. Candidates: four random-name controls (two string, two object), then each candidate twice.
    let str_ctrl = [];
    let obj_ctrl = [];
    let str_ok = true;
    let obj_ok = true;
    for i in 0..4 {
        if !budget(engine) {
            missing("candidate controls");
            str_ok = false;
            obj_ok = false;
            break;
        }
        let name = "c" + randstr(10, false);
        let value = if i < 2 { word() } else { object_value() };
        let r = send_cand(engine, original, root, segs, obj, name, value);
        r.label = "control";
        table.add(r);
        if i < 2 { str_ctrl.push(r); } else { obj_ctrl.push(r); }
    }
    if str_ctrl.len() == 2 && str_ctrl[0].status != str_ctrl[1].status { str_ok = false; }
    if obj_ctrl.len() == 2 && obj_ctrl[0].status != obj_ctrl[1].status { obj_ok = false; }

    for cand in candidates {
        if !str_ok {
            missing("candidate " + cand);
            continue;
        }
        if engine.state("sent") + 2 > 59 {
            missing("candidate " + cand);
            continue;
        }
        let r1 = send_cand(engine, original, root, segs, obj, cand, word());
        let r2 = send_cand(engine, original, root, segs, obj, cand, word());
        if r1.status != r2.status {
            r1.label = "skipped";
            r2.label = "skipped";
            table.add(r1);
            table.add(r2);
            missing("candidate " + cand + " (statuses differ)");
            continue;
        }
        let ctrl = str_ctrl[0];
        let same1 = same_resp(r1, ctrl, base);
        let same2 = same_resp(r2, ctrl, base);
        let res = "UNCLEAR";
        if same1 && same2 {
            if ctrl.status < 400 {
                res = "IGNORED";
            } else if same_as_baseline(ctrl, base) {
                res = "UNCLEAR";
            } else {
                res = "REJECTED";
            }
        } else if !same1 && !same2 {
            if r1.status >= 400 {
                if r1.status == base.status && same_as_baseline(r1, base) {
                    res = "UNCLEAR";
                } else {
                    res = "REJECTED";
                }
            } else {
                res = "RECOGNIZED";
            }
        } else {
            res = "UNCLEAR";
        }
        if res == "IGNORED" && obj_ok && obj_ctrl.len() == 2 {
            if budget(engine) {
                let r3 = send_cand(engine, original, root, segs, obj, cand, object_value());
                let octrl = obj_ctrl[0];
                if !same_resp(r3, octrl, base) {
                    if r3.status < 400 {
                        res = "RECOGNIZED";
                    } else if r3.status == base.status && same_as_baseline(r3, base) {
                        res = "UNCLEAR";
                    } else {
                        res = "REJECTED";
                    }
                }
                r3.label = res;
                table.add(r3);
            } else {
                missing("candidate " + cand + " object value");
            }
        }
        r1.label = res;
        r2.label = res;
        table.add(r1);
        table.add(r2);
        if res == "RECOGNIZED" { recognized.push(cand); }
        else if res == "IGNORED" { ignored.push(cand); }
        else if res == "REJECTED" { rejected.push(cand); }
        else { unclear.push(cand); }
    }

    // 3. Types.
    for f in fields {
        if !(f in obj.keys()) { continue; }
        let v = obj[f];
        let ty = type_of(v);
        if ty == "()" { continue; }
        let probes = [];
        if ty == "string" {
            probes.push(number_value());
            probes.push(object_value());
        } else if ty == "map" {
            probes.push(word());
            probes.push([]);
        } else {
            probes.push(word());
            probes.push(object_value());
        }
        let rows = [];
        let outs = [];
        let planned = probes.len();
        for p in probes {
            if !budget(engine) {
                missing("type of " + f);
                break;
            }
            let m = with_field(obj, f, p);
            let r = send1(engine, json_req(original, root, segs, m), "type " + f);
            let w = if type_of(p) == "string" { p } else { "" };
            let o = outcome(r, base, f, w);
            outs.push(o);
            let row = #{ r: r, o: o };
            rows.push(row);
        }
        let all_rej = outs.len() == planned && planned > 0;
        for o in outs { if o != "rejected" { all_rej = false; } }
        if all_rej {
            typed.push(f);
            for row in rows {
                row.r.label = "TYPE_VALIDATED";
                table.add(row.r);
            }
        } else {
            for row in rows {
                row.r.label = row.o;
                table.add(row.r);
            }
        }
    }

    // Final baseline: the last request kept.
    let last = send1(engine, original, "BASELINE");
    let changed = last.status != baseline.status || !same_as_baseline(last, base);
    last.label = if changed { "BASELINE_CHANGED" } else { "BASELINE" };
    table.add(last);

    let outcome = if changed { "open" } else if recognized.len() > 0 || not_required.len() > 0 || typed.len() > 0 { "confirmed" } else if unclear.len() > 0 { "open" } else { "not_shown" };
    let verdict = `{"required":${json_encode(required)},"not_required":${json_encode(not_required)},"typed":${json_encode(typed)},"recognized":${json_encode(recognized)},"ignored":${json_encode(ignored)},"rejected":${json_encode(rejected)},"unclear":${json_encode(unclear)},"baseline_changed":${changed},"sent":${engine.state("sent")},"outcome":"${outcome}","unsent":[],"next":${json_encode(atk_next("bind-field", ""))}}`;
    print(verdict);
}

fn handle_response(req, interesting) {}

fn budget(engine) { engine.state("sent") < 59 }

fn send1(engine, req, label) {
    let r = engine.send(req, (), #{ literal: true, label: label });
    engine.set_state("sent", engine.state("sent") + 1);
    r
}

fn missing(what) { print("not checked: " + what); }

fn word() { atk_word(12) }

fn number_value() {
    let s = regex_replace_all("[a-z]", randstr(6, true), "7");
    if s.starts_with("0") { s = "1" + s.sub_string(1); }
    parse_int(s)
}

fn object_value() {
    let m = #{};
    m[word()] = word();
    m
}

fn send_cand(engine, original, root, segs, obj, name, value) {
    let m = with_field(obj, name, value);
    send1(engine, json_req(original, root, segs, m), "candidate")
}

fn with_field(m, name, value) {
    let out = #{};
    for k in m.keys() { out[k] = m[k]; }
    out[name] = value;
    out
}

fn without_field(m, name) {
    let out = #{};
    for k in m.keys() { if k != name { out[k] = m[k]; } }
    out
}

fn json_req(original, root, segs, obj) {
    let r = set_at(root, segs, 0, obj);
    let body = json_encode(r);
    let out = http_set_body(original, body);
    http_set_header(out, "Content-Length", `${body.len()}`)
}

fn object_at(v, segs) {
    let cur = v;
    for seg in segs {
        let ty = type_of(cur);
        if ty == "map" {
            if !(seg in cur.keys()) { return (); }
            cur = cur[seg];
        } else if ty == "array" {
            let i = parse_int(seg);
            if i < 0 || i >= cur.len() { return (); }
            cur = cur[i];
        } else {
            return ();
        }
    }
    cur
}

fn set_at(v, segs, i, obj) {
    if i >= segs.len() { return obj; }
    let seg = segs[i];
    if type_of(v) == "array" {
        let n = parse_int(seg);
        let copy = [];
        for j in 0..v.len() {
            if j == n { copy.push(set_at(v[j], segs, i + 1, obj)); } else { copy.push(v[j]); }
        }
        return copy;
    }
    let out = #{};
    for k in v.keys() {
        if k == seg { out[k] = set_at(v[k], segs, i + 1, obj); } else { out[k] = v[k]; }
    }
    out
}

fn leaf_string(v) {
    let ty = type_of(v);
    if ty == "string" { return v; }
    if ty == "()" { return "null"; }
    if ty == "bool" { return if v { "true" } else { "false" }; }
    `${v}`
}

fn flatten_val(v, path) {
    let out = #{};
    let ty = type_of(v);
    if ty == "map" {
        for k in v.keys() {
            let p = if path == "" { k } else { path + "." + k };
            let sub = flatten_val(v[k], p);
            for sk in sub.keys() { out[sk] = sub[sk]; }
        }
    } else if ty == "array" {
        for i in 0..v.len() {
            let p = if path == "" { `${i}` } else { path + "." + i };
            let sub = flatten_val(v[i], p);
            for sk in sub.keys() { out[sk] = sub[sk]; }
        }
    } else {
        out[path] = leaf_string(v);
    }
    out
}

fn leaves(body) {
    let root = ();
    let ok = true;
    try { root = json_decode(body); } catch { ok = false; }
    if ok { return flatten_val(root, ""); }
    let text = regex_replace_all("(?s)<[^>]*>", body, " ");
    text = regex_replace_all("\\s+", text, " ");
    text.trim();
    if text.len() > 4096 { text = text.sub_string(0, 4096); }
    let out = #{};
    out[""] = text;
    out
}

fn leaf_line(path, val) {
    if path == "" { return val; }
    path + "=" + val
}

fn re_escape(s) {
    let out = "";
    for c in s.chars() {
        if "\\.^$|?*+()[]{}-".contains(c) { out += "\\"; }
        out += c;
    }
    out
}

fn norm(text, word, field) {
    let t = regex_replace_all("\\b\\d{4}-\\d{2}-\\d{2}(?:[T ]\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d+)?)?(?:Z|[+-]\\d{2}:?\\d{2})?)?\\b", text, "{n}");
    t = regex_replace_all("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b", t, "{n}");
    t = regex_replace_all("(?i)\\b0x[0-9a-f]+\\b|\\b[0-9a-f]{8,}\\b", t, "{n}");
    t = regex_replace_all("\\b\\d+(?:\\.\\d+)?\\b", t, "{n}");
    if word != "" { t = regex_replace_all(re_escape(word), t, "{value}"); }
    if field != "" { t = regex_replace_all(re_escape(field), t, "{name}"); }
    t
}

fn norm_plain(text) { norm(text, "", "") }

fn prepare_base(b1, b2, baseline) {
    let l1 = leaves(http_body(b1.response));
    let l2 = leaves(http_body(b2.response));
    let stable = #{};
    let unstable = [];
    let keys = [];
    for k in l1.keys() { keys.push(k); }
    for k in l2.keys() { if !(k in keys) { keys.push(k); } }
    for k in keys {
        if (k in l1.keys()) && (k in l2.keys()) && norm_plain(leaf_line(k, l1[k])) == norm_plain(leaf_line(k, l2[k])) {
            stable[k] = l1[k];
        } else {
            unstable.push(k);
        }
    }
    #{ stable: stable, unstable: unstable, status: baseline.status, raw_body: http_body(baseline.response) }
}

fn analyze(r, base, field, word) {
    let ls = leaves(http_body(r.response));
    let stable = base.stable;
    let stable_keys = stable.keys();
    let norm_lines = [];
    let raw_lines = [];
    for path in ls.keys() {
        if path in base.unstable { continue; }
        let raw_leaf = leaf_line(path, ls[path]);
        let new_norm = norm(raw_leaf, word, field);
        if path in stable_keys {
            let old_norm = norm(leaf_line(path, stable[path]), word, field);
            if old_norm == new_norm { continue; }
        }
        norm_lines.push(new_norm);
        raw_lines.push(raw_leaf);
    }
    #{ norm: join_lines(norm_lines), raw: join_lines(raw_lines) }
}

fn join_lines(lines) {
    let out = "";
    for line in lines {
        if out != "" { out += "\n"; }
        out += line;
    }
    out
}

fn names_field(raw, normed, field) {
    if field == "" { return false; }
    if raw.to_lower().contains(field.to_lower()) { return true; }
    normed.contains("{name}")
}

fn blocked(r, base) {
    let statuses = [403, 406, 418, 429, 451, 501, 999];
    if (r.status in statuses) && r.status != base.status { return true; }
    let re = "(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected";
    regex_is_match(re, http_body(r.response)) && !regex_is_match(re, base.raw_body)
}

fn outcome(r, base, field, word) {
    if r.status == 0 { return "unclear"; }
    let a = analyze(r, base, field, word);
    let names = names_field(a.raw, a.norm, field);
    let error_like = regex_is_match("(?i)error|invalid|required|missing|must |should |expected|cannot|not a valid", a.norm);
    if r.status >= 500 && r.status != 501 { return "server_error"; }
    if r.status >= 400 {
        if names { return "rejected"; }
        if (r.status == 400 || r.status == 422) && r.status != base.status { return "rejected"; }
        if blocked(r, base) { return "filtered"; }
        return "unclear";
    }
    if names && error_like { return "rejected"; }
    if error_like { return "unclear"; }
    if blocked(r, base) { return "filtered"; }
    if r.status < 400 { return "accepted"; }
    "unclear"
}

fn norm_leaves(r, base) {
    let ls = leaves(http_body(r.response));
    let out = #{};
    for k in ls.keys() {
        if k in base.unstable { continue; }
        out[k] = norm_plain(leaf_line(k, ls[k]));
    }
    out
}

fn same_resp(r1, r2, base) {
    if r1.status != r2.status { return false; }
    let a = norm_leaves(r1, base);
    let b = norm_leaves(r2, base);
    if a.len() != b.len() { return false; }
    for k in a.keys() {
        if !(k in b.keys()) { return false; }
        if a[k] != b[k] { return false; }
    }
    true
}

fn same_as_baseline(r, base) {
    if r.status != base.status { return false; }
    let ls = leaves(http_body(r.response));
    let stable = base.stable;
    let seen = 0;
    for k in ls.keys() {
        if k in base.unstable { continue; }
        if !(k in stable.keys()) { return false; }
        if norm_plain(leaf_line(k, ls[k])) != norm_plain(leaf_line(k, stable[k])) { return false; }
        seen += 1;
    }
    seen == stable.len()
}
