// CSRF chain: per payload, send()s a GET of the token page (base_input line 1, e.g. /my-account) with target.req's headers, reads the value of the input named on line 2 (default csrf) and the Set-Cookie values, then send()s target.req (%s = payload) with that token as a form or query parameter and those cookies, one chain at a time. Lines 3+ of base_input are the payloads (at most 500); without %s one chain runs. Keeps every final response, labelled with its payload.
fn queue_requests(target, wordlists) {
    let lines = [];
    for line in target.base_input.split("\n") { let v = line; v.trim(); lines.push(v); }
    if lines.len() == 0 || lines[0] == "" { throw "csrf-chain: base_input line 1 must be the token page path"; }
    let page = lines[0];
    let name = if lines.len() > 1 && lines[1] != "" { lines[1] } else { "csrf" };
    let has_marker = target.req.contains("%s");
    let payloads = [];
    for i in 2..lines.len() { if lines[i] != "" { payloads.push(lines[i]); } }
    if has_marker && payloads.len() == 0 { throw "csrf-chain: target.req has %s but base_input has no payloads (lines 3+)"; }
    if payloads.len() > 500 { throw "csrf-chain: base_input holds more than 500 payloads"; }
    if !has_marker { payloads = ["chain"]; }
    let form = http_set_request_line(target.req, "GET", page);
    for h in ["Content-Type", "Content-Length", "Transfer-Encoding"] { form = http_remove_header(form, h); }
    form = http_set_body(form, "");
    form.replace("%s", "");
    let re_name = "";
    for c in name.chars() { if "\\.^$|?*+()[]{}-".contains(c) { re_name += "\\"; } re_name += c; }
    let pattern = "(?is)<input[^>]*name=[\"']?" + re_name + "[\"'\\s>/][^>]*value=[\"']([^\"']*)|<input[^>]*value=[\"']([^\"']*)[\"'][^>]*name=[\"']?" + re_name + "[\"'\\s>/]";
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1 });
    for p in payloads {
        let got = engine.send(form, (), #{ label: "token page" });
        if got.status == 0 { throw "csrf-chain: token page failed: " + got.error; }
        let m = regex_captures_all(pattern, got.response);
        if m.len() == 0 { throw "csrf-chain: no input named " + name + " on " + page; }
        let token = if type_of(m[0][1]) == "string" { m[0][1] } else { m[0][2] };
        let post = http_set_param(target.req, name, token);
        let jar = http_response_cookies(got.response);
        for k in jar.keys() { post = http_set_cookie(post, k, jar[k]); }
        let r = if has_marker { engine.send(post, p, #{ label: p }) } else { engine.send(post, (), #{ label: p }) };
        table.add(r);
    }
}

fn handle_response(req, interesting) { table.add(req); }
