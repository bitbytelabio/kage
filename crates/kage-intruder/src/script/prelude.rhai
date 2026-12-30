// Shared helpers prepended to every intruder script (neutral names, no target-specific state).

fn atk_lines(base_input) {
    let out = [];
    for raw in base_input.split("\n") {
        let line = raw;
        line.trim();
        if line != "" { out.push(line); }
    }
    out
}

fn atk_opt(lines, key, fallback) {
    let prefix = key + "=";
    for d in lines {
        if d.starts_with(prefix) { return d.sub_string(prefix.len()); }
    }
    fallback
}

fn atk_has(lines, key) {
    let prefix = key + "=";
    for d in lines {
        if d.starts_with(prefix) { return true; }
    }
    false
}

fn atk_list(lines, key) {
    let prefix = key + "=";
    let out = [];
    for d in lines {
        if d.starts_with(prefix) { out.push(d.sub_string(prefix.len())); }
    }
    out
}

// The point id from base_input ("point=<id>"), or the exchange's only insertion point.
fn atk_join(list, sep) {
    let out = "";
    for i in 0..list.len() {
        if i > 0 { out += sep; }
        out += list[i];
    }
    out
}

fn atk_point(req, lines) {
    let named = atk_opt(lines, "point", "");
    let points = http_insertion_points(req);
    if named != "" {
        for p in points { if p.id == named { return named; } }
        let ids = [];
        for p in points { ids.push(p.id); }
        throw "unknown point " + named + "; points: " + atk_join(ids, ", ");
    }
    if points.len() == 1 { return points[0].id; }
    let ids = [];
    for p in points { ids.push(p.id); }
    if points.len() == 0 { throw "the request has no insertion points; put the value in path, query, form, JSON, cookie or an injectable header"; }
    throw "point=<id> is required: the request has " + points.len() + " insertion points: " + atk_join(ids, ", ");
}

fn atk_point_value(req, id) {
    for p in http_insertion_points(req) {
        if p.id == id { return p.value; }
    }
    ()
}

// `text` without what changes by itself: dates, times, ids and tokens.
fn atk_mask(text) {
    regex_replace_all("[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]+)?)?|(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})|(?i:[0-9a-f]{16,})|[A-Za-z0-9_]{24,}|[0-9]{10,}", text, "~")
}

// `text` with every form of the echoed `written` turned back into `value`, masked.
fn atk_plain(text, written, value) {
    let text = atk_mask(text);
    if written != "" {
        let json = json_encode(written);
        let html = written;
        html.replace("&", "&amp;");
        html.replace("<", "&lt;");
        html.replace(">", "&gt;");
        html.replace("\"", "&quot;");
        let forms = [written, json.sub_string(1, json.len() - 2), url_encode(written)];
        for quote in ["'", "&#39;", "&#039;", "&#x27;", "&apos;"] {
            let form = html;
            form.replace("'", quote);
            forms.push(form);
        }
        let value = atk_mask(value);
        for form in forms { text.replace(atk_mask(form), value); }
    }
    text
}

fn atk_location(response) {
    let v = http_header(response, "Location");
    if v == () { "" } else { v }
}

fn atk_same(a, b, written, value) {
    a.status == b.status
        && atk_plain(atk_location(a.response), written, value) == atk_plain(atk_location(b.response), written, value)
        && atk_plain(http_body(a.response), written, value) == atk_plain(http_body(b.response), written, value)
}

fn atk_block(body) {
    regex_is_match("(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected", body)
}

fn atk_header(response, name) {
    let v = http_header(response, name);
    if v == () { "" } else { `${v}` }
}

fn atk_req_method(req) {
    let line = req.split("\n")[0];
    line.trim();
    line.split(" ")[0].to_upper()
}

fn atk_read_only(method) {
    method in ["GET", "HEAD", "OPTIONS"]
}

fn atk_origin_path(path) {
    if path.starts_with("/") && !path.starts_with("//") && !path.contains("://") && !path.contains(" ") {
        return true;
    }
    false
}

fn atk_short(text, n) {
    if text.len() > n { text.sub_string(0, n) } else { text }
}

fn atk_state(lines) {
    let raw = atk_opt(lines, "state", "");
    if raw == "" { return (); }
    try { json_decode(base64_decode(raw).as_string()) } catch { throw "state is not a base64 JSON checkpoint"; }
}

fn atk_b64(value) {
    base64_encode(json_encode(value))
}

// Sends one request synchronously, adds it to the table and counts it.
fn atk_send(engine, req, label) {
    let r = engine.send(req, (), #{ literal: true, label: label });
    engine.set_state("sent", engine.state("sent") + 1);
    table.add(r);
    r
}

fn atk_budget(engine, max) {
    engine.state("sent") < max
}

// Applies `hdr=Name: value` lines from base_input to `req`.
fn atk_apply_hdrs(req, lines) {
    let out = req;
    for d in lines {
        if d.starts_with("hdr=") {
            let h = d.sub_string(4);
            let colon = h.index_of(":");
            if colon > 0 {
                out = http_set_header(out, h.sub_string(0, colon), h.sub_string(colon + 1).trim());
            }
        }
    }
    out
}

// Next intruder call as a JSON object (exchange_id omitted if empty).
fn atk_next(example, base_input) {
    let id = target.exchange_id;
    let request_call = #{ example: example, base_input: base_input };
    if id != "" { request_call.exchange_id = id; }
    request_call
}

fn atk_next_with(example, base_input, extra) {
    let request_call = atk_next(example, base_input);
    for k in extra.keys() { request_call[k] = extra[k]; }
    request_call
}


// Whether a point's value is a whole GraphQL document rather than one argument literal.
fn atk_whole_doc(value) {
    let v = value.trim();
    if v == "" { return false; }
    if v.starts_with("{") {
        let is_json = true;
        try { json_decode(v); } catch { is_json = false; }
        return !is_json;
    }
    v.starts_with("query ") || v.starts_with("query{") || v.starts_with("mutation ") || v.starts_with("mutation{") || v.starts_with("subscription ") || v.starts_with("subscription{")
}


// Whether the request is a read: GET/HEAD/OPTIONS, or a POST that carries a GraphQL query (not
// a mutation or subscription).
fn atk_read_ok(req, lines) {
    let m = atk_req_method(req);
    if atk_read_only(m) { return true; }
    if m != "POST" { return false; }
    let b = http_body(req);
    let doc = regex_is_match("(?i)\"query\"\\s*:", b)
        || regex_is_match("(?i)(^|[?&])query=", b)
        || regex_is_match("(?s)^\\s*(query|mutation|subscription)\\b", b);
    if !doc { return false; }
    // The word can be written with the escapes of JSON or of a form.
    let texts = [b];
    try { texts += url_decode(b); } catch { }
    try { texts += json_encode(json_decode(b)); } catch { }
    !texts.some(|text| regex_is_match("(?i)\\b(mutation|subscription)\\b", text))
}


// A random integer in lo..hi (hi exclusive).
fn atk_num(lo, hi) {
    let b = random_bytes(2);
    lo + (b[0] * 256 + b[1]) % (hi - lo)
}

// A random marker word of n letters and digits (starts with a letter).
fn atk_word(n) {
    let letters = "abcdefghijklmnopqrstuvwxyz";
    let first = letters.sub_string(atk_num(0, 26), 1);
    first + randstr(n, true)
}


// The expected numeric answer computed from a random marker: sum of its character codes times
// 31 plus 17 (same formula make_upload.py writes into executed markers).
fn atk_marker_answer(marker) {
    let sum = 0;
    for c in marker.chars() { sum += c.to_int(); }
    (sum * 31 + 17) % 900000 + 100000
}

// Whether `body` shows `marker` executed with its computed answer (not its source text).
fn atk_marker_executed(body, marker) {
    if marker == "" { return false; }
    if regex_is_match("(?i)<\\?php|<%|<%@|echo[^\\n]*" + marker, body) { return false; }
    let answer = atk_marker_answer(marker);
    regex_is_match(regex_escape(marker) + "[ \\t]+" + answer + "([^0-9]|$)", body)
        || body.contains(marker + " " + answer)
}

fn regex_escape(s) {
    let out = "";
    for c in s.chars() {
        if "\\.^$|?*+()[]{}-".contains(c) { out += "\\"; }
        out += c;
    }
    out
}
