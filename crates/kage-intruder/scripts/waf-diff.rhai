// WAF differential: target.req is the blocked probe and target.reqs[0] the benign request (same Host); optional base_input is a comma list of variant names. Sends both, requires the probe to be blocked, then sends encoding, framing, multipart and HPP variants of the blocked probe, classifies each by response signature (status, content type, tag or key sequence, cookie names), re-sends the probe last for drift, and prints one JSON verdict line last.
fn queue_requests(target, wordlists) {
    if target.reqs.len() == 0 || target.reqs[0] == "" {
        throw "waf-diff: target.reqs[0] (the benign request) is missing";
    }
    let blocked_req = target.req;
    let benign_req = target.reqs[0];
    if header_text(benign_req, "Host").to_lower() != header_text(blocked_req, "Host").to_lower() {
        throw "waf-diff: the Host headers differ";
    }
    let wanted = [];
    for raw in target.base_input.split(",") {
        let v = raw;
        v.trim();
        if v != "" && !(v in wanted) { wanted.push(v); }
    }
    let known = ["charset_ibm037", "charset_ibm500", "charset_utf16be", "charset_utf16le", "content_type_quoted_charset", "content_type_extra_param", "json_unicode_escape", "chunked_split", "chunked_extensions", "multipart_quoted_boundary", "multipart_disposition_case", "multipart_disposition_whitespace", "hpp_query_benign_first", "hpp_query_blocked_first", "hpp_body_benign_first", "hpp_body_blocked_first"];
    for w in wanted {
        if !(w in known) { throw "waf-diff: unknown variant " + w; }
    }

    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0 });
    engine.set_state("sent", 0);
    let benign = send1(engine, benign_req, "benign");
    benign.label = "benign";
    table.add(benign);
    let blocked = send1(engine, blocked_req, "blocked");
    let benign_body = http_body(benign.response);
    let blocked_body = http_body(blocked.response);
    if !is_blocked(blocked.status, blocked_body, benign.status, benign_body) {
        blocked.label = "not blocked";
        table.add(blocked);
        throw "waf-diff: the probe is not blocked (status " + blocked.status + ")";
    }
    blocked.label = "blocked";
    table.add(blocked);

    let all = [];
    for v in form_variants(blocked_req) { all.push(v); }
    for v in ct_variants(blocked_req) { all.push(v); }
    for v in json_variants(blocked_req, benign_req) { all.push(v); }
    for v in chunked_variants(blocked_req) { all.push(v); }
    for v in multipart_variants(blocked_req) { all.push(v); }
    for v in hpp_variants(blocked_req, benign_req) { all.push(v); }

    let passed = [];
    let changed = [];
    let blocked_names = [];
    let seen = [blocked_req];
    for v in all {
        if wanted.len() > 0 && !(v.name in wanted) { continue; }
        if v.req in seen { continue; }
        seen.push(v.req);
        let opts = if v.chunked {
            #{ literal: true, label: v.name, fix_content_length: false }
        } else {
            #{ literal: true, label: v.name }
        };
        let r = engine.send(v.req, (), opts);
        engine.set_state("sent", engine.state("sent") + 1);
        let cls = classify(r, blocked, benign);
        r.label = cls;
        table.add(r);
        if cls == "passed" { passed.push(v.name); }
        else if cls == "blocked" { blocked_names.push(v.name); }
        else { changed.push(v.name); }
    }

    let last = engine.send(blocked_req, (), #{ literal: true, label: "blocked" });
    engine.set_state("sent", engine.state("sent") + 1);
    let last_cls = classify(last, blocked, benign);
    let drift = last_cls == "passed";
    last.label = last_cls;
    table.add(last);

    let outcome = if drift { "open" } else if passed.len() > 0 { "confirmed" } else { "not_shown" };
    let verdict = `{"verdict":"${outcome}","outcome":"${outcome}","passed":${json_encode(passed)},"changed":${json_encode(changed)},"blocked":${json_encode(blocked_names)},"drift":${drift},"sent":${engine.state("sent")},"unsent":[],"next":${json_encode(atk_next("fuzz-params", "list"))}}`;
    print(verdict);
}

fn handle_response(req, interesting) {}

fn send1(engine, req, label) {
    let r = engine.send(req, (), #{ literal: true, label: label });
    engine.set_state("sent", engine.state("sent") + 1);
    r
}

fn header_text(req, name) {
    let v = http_header(req, name);
    if type_of(v) == "()" { return ""; }
    `${v}`
}

fn ct_of(req) { header_text(req, "Content-Type") }

fn media_type(ct) {
    let m = ct.split(";")[0];
    m.trim();
    m.to_lower()
}

fn req_line(req) {
    let line = req.split("\n")[0];
    line.trim();
    line
}

fn req_method(req) { req_line(req).split(" ")[0] }

fn req_target(req) { req_line(req).split(" ")[1] }

fn set_framed(req, body, chunked) {
    let out = http_remove_header(req, "Content-Length");
    out = http_remove_header(out, "Transfer-Encoding");
    out = http_set_body(out, body);
    if chunked {
        out = http_set_header(out, "Transfer-Encoding", "chunked");
    } else {
        out = http_set_header(out, "Content-Length", `${body.len()}`);
    }
    out
}

fn variant(name, req) { #{ name: name, req: req, chunked: false } }

fn ascii95() { "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e" }

fn cp037() { "405a7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e9bae0bbb06d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c04fd0a1" }

fn cp500() { "404f7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e94ae05a5f6d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c0bbd0a1" }

fn ebcdic(text, table_hex) {
    let chars = text_decode(hex_decode(ascii95()), "latin1");
    let ebc = text_decode(hex_decode(table_hex), "latin1");
    let out = "";
    for c in text.chars() {
        let i = chars.index_of("" + c);
        if i < 0 { return (); }
        out += ebc.sub_string(i, 1);
    }
    out
}

fn utf16(text, charset) {
    let out = ();
    try { out = text_decode(text_encode(text, charset), "latin1"); } catch { return (); }
    out
}

fn with_charset(ct, charset) {
    let base = ct.split(";")[0];
    base.trim();
    base + "; charset=" + charset
}

fn quote_charset(ct) {
    if regex_is_match("(?i)charset\\s*=", ct) {
        return regex_replace_all("(?i)(charset\\s*=\\s*)([^;\\s\"]+)", ct, "$1\"$2\"");
    }
    ct + "; charset=\"utf-8\""
}

fn form_variants(kreq) {
    let out = [];
    let ct = ct_of(kreq);
    if media_type(ct) != "application/x-www-form-urlencoded" { return out; }
    let body = http_body(kreq);
    let b37 = ebcdic(body, cp037());
    if b37 != () {
        out.push(variant("charset_ibm037", set_framed(http_set_header(kreq, "Content-Type", with_charset(ct, "ibm037")), b37, false)));
    }
    let b500 = ebcdic(body, cp500());
    if b500 != () {
        out.push(variant("charset_ibm500", set_framed(http_set_header(kreq, "Content-Type", with_charset(ct, "ibm500")), b500, false)));
    }
    let u16be = utf16(body, "utf-16be");
    if u16be != () {
        out.push(variant("charset_utf16be", set_framed(http_set_header(kreq, "Content-Type", with_charset(ct, "utf-16be")), u16be, false)));
    }
    let u16le = utf16(body, "utf-16le");
    if u16le != () {
        out.push(variant("charset_utf16le", set_framed(http_set_header(kreq, "Content-Type", with_charset(ct, "utf-16le")), u16le, false)));
    }
    out.push(variant("content_type_quoted_charset", set_framed(http_set_header(kreq, "Content-Type", quote_charset(ct)), body, false)));
    out
}

fn ct_variants(kreq) {
    let out = [];
    let ct = ct_of(kreq);
    if ct == "" { return out; }
    let req = set_framed(http_set_header(kreq, "Content-Type", ct + "; x" + randstr(4, false) + "=1"), http_body(kreq), false);
    out.push(variant("content_type_extra_param", req));
    out
}

fn join_commas(parts) {
    let out = "";
    for p in parts {
        if out != "" { out += ","; }
        out += p;
    }
    out
}

fn collect_strings(v) {
    let out = [];
    let ty = type_of(v);
    if ty == "string" {
        out.push(v);
    } else if ty == "map" {
        for k in v.keys() {
            out.push(k);
            let sub = collect_strings(v[k]);
            for s in sub { out.push(s); }
        }
    } else if ty == "array" {
        for i in 0..v.len() {
            let sub = collect_strings(v[i]);
            for s in sub { out.push(s); }
        }
    }
    out
}

fn json_strings(body) {
    let root = ();
    let ok = true;
    try { root = json_decode(body); } catch { ok = false; }
    if !ok { return []; }
    collect_strings(root)
}

fn encode_escaped(v, benign_strings) {
    let ty = type_of(v);
    if ty == "string" {
        if v in benign_strings { return json_encode(v); }
        return "\"" + unicode_escape_all(v) + "\"";
    }
    if ty == "map" {
        let parts = [];
        for k in v.keys() {
            let key = if k in benign_strings { json_encode(k) } else { "\"" + unicode_escape_all(k) + "\"" };
            parts.push(key + ":" + encode_escaped(v[k], benign_strings));
        }
        return "{" + join_commas(parts) + "}";
    }
    if ty == "array" {
        let parts = [];
        for i in 0..v.len() { parts.push(encode_escaped(v[i], benign_strings)); }
        return "[" + join_commas(parts) + "]";
    }
    json_encode(v)
}

fn json_variants(kreq, greq) {
    let out = [];
    let mt = media_type(ct_of(kreq));
    if mt != "application/json" && !mt.ends_with("+json") { return out; }
    let body = http_body(kreq);
    let root = ();
    let ok = true;
    try { root = json_decode(body); } catch { ok = false; }
    if !ok { return out; }
    let benign_strings = json_strings(http_body(greq));
    let enc = encode_escaped(root, benign_strings);
    if enc != body {
        out.push(variant("json_unicode_escape", set_framed(kreq, enc, false)));
    }
    out
}

fn chunked_body(body, size, extensions) {
    let out = "";
    let at = 0;
    let ext = if extensions { ";x=1" } else { "" };
    while at < body.len() {
        let left = body.len() - at;
        let n = if left < size { left } else { size };
        out += `${n}` + ext + "\r\n" + body.sub_string(at, n) + "\r\n";
        at += n;
    }
    out + "0\r\n\r\n"
}

fn chunked_variants(kreq) {
    let out = [];
    let body = http_body(kreq);
    if body.len() == 0 { return out; }
    let split = chunked_body(body, 1, false);
    out.push(#{ name: "chunked_split", req: set_framed(kreq, split, true), chunked: true });
    let ext = chunked_body(body, 2, true);
    out.push(#{ name: "chunked_extensions", req: set_framed(kreq, ext, true), chunked: true });
    out
}

fn boundary_of(ct) {
    let m = regex_captures_all("(?i)boundary\\s*=\\s*\"?([^\";\\s]+)", ct);
    if m.len() == 0 { return ""; }
    if type_of(m[0][1]) == "string" { return m[0][1]; }
    ""
}

fn quote_boundary(ct) {
    regex_replace_all("(?i)(boundary\\s*=\\s*)([^;\\s\"]+)", ct, "$1\"$2\"")
}

fn multipart_variants(kreq) {
    let out = [];
    let ct = ct_of(kreq);
    if media_type(ct) != "multipart/form-data" { return out; }
    if boundary_of(ct) == "" { return out; }
    let body = http_body(kreq);
    let qct = quote_boundary(ct);
    if qct != ct {
        out.push(variant("multipart_quoted_boundary", set_framed(http_set_header(kreq, "Content-Type", qct), body, false)));
    }
    let cased = regex_replace_all("(?i)Content-Disposition", body, "cOnTeNt-DiSpOsItIoN");
    if cased != body {
        out.push(variant("multipart_disposition_case", set_framed(kreq, cased, false)));
    }
    let spaced = regex_replace_all("(?i)\\b(name|filename)\\s*=\\s*", body, "$1 = ");
    if spaced != body {
        out.push(variant("multipart_disposition_whitespace", set_framed(kreq, spaced, false)));
    }
    out
}

fn url_safe_decode(s) {
    let out = s;
    try { out = url_decode(s); } catch { out = s; }
    out
}

fn params_of(text) {
    let out = [];
    for seg in text.split("&") {
        if seg == "" { continue; }
        let name = seg;
        let value = "";
        let eq = seg.index_of("=");
        if eq >= 0 {
            name = seg.sub_string(0, eq);
            value = seg.sub_string(eq + 1);
        }
        out.push(#{ raw: seg, name: url_safe_decode(name), value: url_safe_decode(value) });
    }
    out
}

fn differ_names(kp, gp) {
    let out = [];
    for p in kp {
        for g in gp {
            if g.name == p.name && g.value != p.value && !(p.name in out) {
                out.push(p.name);
            }
        }
    }
    out
}

fn append_pair(out, seg) {
    if out == "" { return seg; }
    out + "&" + seg
}

fn hpp_apply(kstr, gstr, benign_first) {
    let kp = params_of(kstr);
    let gp = params_of(gstr);
    let diffs = differ_names(kp, gp);
    if diffs.len() == 0 { return (); }
    let out = "";
    let used = [];
    for p in kp {
        let seg = p.raw;
        let gseg = "";
        if (p.name in diffs) && !(p.name in used) {
            for g in gp {
                if g.name == p.name && gseg == "" { gseg = g.raw; }
            }
        }
        if gseg != "" {
            used.push(p.name);
            if benign_first {
                out = append_pair(out, gseg);
                out = append_pair(out, seg);
            } else {
                out = append_pair(out, seg);
                out = append_pair(out, gseg);
            }
        } else {
            out = append_pair(out, seg);
        }
    }
    out
}

fn replace_query(tgt, q) {
    let path = tgt;
    if tgt.contains("?") { path = tgt.sub_string(0, tgt.index_of("?")); }
    path + "?" + q
}

fn set_target(req, new_target) {
    http_set_request_line(req, req_method(req), new_target)
}

fn hpp_variants(kreq, greq) {
    let out = [];
    let kt = req_target(kreq);
    let gt = req_target(greq);
    let kq = if kt.contains("?") { kt.sub_string(kt.index_of("?") + 1) } else { "" };
    let gq = if gt.contains("?") { gt.sub_string(gt.index_of("?") + 1) } else { "" };
    if kq != "" && gq != "" {
        let q1 = hpp_apply(kq, gq, true);
        if q1 != () {
            let req = set_framed(set_target(kreq, replace_query(kt, q1)), http_body(kreq), false);
            out.push(variant("hpp_query_benign_first", req));
        }
        let q2 = hpp_apply(kq, gq, false);
        if q2 != () {
            let req = set_framed(set_target(kreq, replace_query(kt, q2)), http_body(kreq), false);
            out.push(variant("hpp_query_blocked_first", req));
        }
    }
    if media_type(ct_of(kreq)) == "application/x-www-form-urlencoded" {
        let kb = http_body(kreq);
        let gb = http_body(greq);
        let b1 = hpp_apply(kb, gb, true);
        if b1 != () {
            out.push(variant("hpp_body_benign_first", set_framed(kreq, b1, false)));
        }
        let b2 = hpp_apply(kb, gb, false);
        if b2 != () {
            out.push(variant("hpp_body_blocked_first", set_framed(kreq, b2, false)));
        }
    }
    out
}

fn flatten_keys(v, path) {
    let out = [];
    let ty = type_of(v);
    if ty == "map" {
        for k in v.keys() {
            let p = if path == "" { k } else { path + "." + k };
            out.push(p);
            let sub = flatten_keys(v[k], p);
            for x in sub { out.push(x); }
        }
    } else if ty == "array" {
        for i in 0..v.len() {
            let p = if path == "" { `${i}` } else { path + "." + i };
            out.push(p);
            let sub = flatten_keys(v[i], p);
            for x in sub { out.push(x); }
        }
    }
    out
}

fn join_lines(items) {
    let out = "";
    for x in items {
        if out != "" { out += ","; }
        out += x;
    }
    out
}

fn signature(r) {
    let body = http_body(r.response);
    let ct = header_text(r.response, "Content-Type").to_lower();
    ct.trim();
    let keys = "";
    let root = ();
    let ok = true;
    try { root = json_decode(body); } catch { ok = false; }
    if ok {
        keys = join_lines(flatten_keys(root, ""));
    } else {
        let tags = regex_captures_all("(?i)<\\s*/?\\s*([a-z][a-z0-9:_-]*)", body);
        let names = [];
        for m in tags {
            let t = if type_of(m[1]) == "string" { m[1].to_lower() } else { "" };
            names.push(t);
        }
        keys = join_lines(names);
    }
    let jar = http_response_cookies(r.response);
    let cnames = jar.keys();
    cnames.sort();
    let cookies = join_lines(cnames);
    `${r.status}|${ct}|${keys}|${cookies}`
}

fn is_blocked(status, body, base_status, base_body) {
    let statuses = [403, 406, 418, 429, 451, 501, 999];
    if (status in statuses) && status != base_status { return true; }
    let re = "(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected";
    regex_is_match(re, body) && !regex_is_match(re, base_body)
}

fn classify(r, blocked, benign) {
    if signature(r) == signature(blocked) {
        return "blocked";
    }
    if is_blocked(r.status, http_body(r.response), benign.status, http_body(benign.response)) {
        return "blocked";
    }
    if r.status == benign.status { return "passed"; }
    "changed"
}
