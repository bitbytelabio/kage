// Backslash Powered Scanner diffing: %s follows a parameter's value. Per probe (backslash, quotes, interpolation, comments, arithmetic, ORDER BY, unicode escapes) sends 3 break and 3 escape payloads and keeps one of each when the two groups differ consistently in status or line count. Payloads are URL-encoded unless base_input is "raw".
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100 });
    let list = probes();
    for i in 0..list.len() {
        let p = list[i];
        engine.set_state(`${i}`, #{ brk: [], esc: [] });
        for turn in 0..3 {
            send(engine, "b", i, p.anchor, p.brk[turn % p.brk.len()]);
            send(engine, "e", i, p.anchor, p.esc[turn % p.esc.len()]);
        }
    }
}
// brk: payloads that break the syntax; esc: the same characters escaped; anchor: put a random word before the payload.
fn probes() {
    [
        #{ name: "Backslash", anchor: true, brk: ["\\", "\\\\\\"], esc: ["\\\\", "\\\\\\\\"] },
        #{ name: "String - apostrophe (backslash)", anchor: true, brk: ["z'z", "\\zz'z", "z/'z"], esc: ["z\\'z", "z\\\\\\'z"] },
        #{ name: "String - apostrophe (doubled)", anchor: true, brk: ["z'z", "\\zz'z", "z/'z"], esc: ["z''z", "z\\''z"] },
        #{ name: "String - doublequoted", anchor: true, brk: ["\"", "\\zz\""], esc: ["\\\""] },
        #{ name: "String - backtick", anchor: true, brk: ["`", "\\z`"], esc: ["\\`"] },
        #{ name: "Interpolation - curly", anchor: true, brk: ["{{z", "z{{z"], esc: ["z}}z", "}}z", "z}}"] },
        #{ name: "Interpolation - dollar", anchor: true, brk: ["${{z", "z${{z"], esc: ["$}}", "}}$z", "z$}}z"] },
        #{ name: "Interpolation - percent", anchor: true, brk: ["%{{41", "41%{{41"], esc: ["%}}", "}}%41", "41%}}41"] },
        #{ name: "Escape sequence - unicode", anchor: true, brk: ["\\g0041", "\\z0041"], esc: ["\\u0041", "\\u0042"] },
        #{ name: "Comment injection", anchor: false, brk: ["/'z*/**/", "/*/*/z'*/", "/*z'/"], esc: ["/*'z*/", "/**z'*/", "/*//z'//*/"] },
        #{ name: "Divide by 0", anchor: false, brk: ["/0", "/00", "/000"], esc: ["/1", "-0", "/01", "-00"] },
        #{ name: "Order-by function injection", anchor: false, brk: [",abz(1)", ",abs(0,1)", ",abs()"], esc: [",ABS(1)", ",abs(1)", ",abs(01)"] },
    ]
}
// The label keeps the side (b or e), the probe index and the payload.
fn send(engine, side, i, anchor, text) {
    let payload = if anchor { randstr(4, false) + text } else { text };
    if target.base_input != "raw" { payload = url_encode(payload); }
    engine.queue(target.req, payload, #{ label: `${side}${i}:${text}` });
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    let label = req.label;
    let key = label.sub_string(1, label.index_of(":") - 1);
    let seen = engine.state(key);
    let group = if label.starts_with("b") { seen.brk } else { seen.esc };
    group.push(req);
    if label.starts_with("b") { seen.brk = group; } else { seen.esc = group; }
    engine.set_state(key, seen);
    let brk = seen.brk;
    let esc = seen.esc;
    if brk.len() < 3 || esc.len() < 3 { return; }
    for r in brk + esc { if r.status == 0 { return; } }
    let status = agree(brk, 0) && agree(esc, 0) && brk[0].status != esc[0].status;
    let lines = agree(brk, 1) && agree(esc, 1) && brk[0].line_count != esc[0].line_count;
    if !status && !lines { return; }
    let name = probes()[parse_int(key)].name;
    report(brk[0], name + " break: ");
    report(esc[0], name + " escape: ");
}
fn attribute(req, which) { if which == 0 { req.status } else { req.line_count } }
// Whether every response of the group has the same status (0) or line count (1).
fn agree(group, which) {
    for r in group { if attribute(r, which) != attribute(group[0], which) { return false; } }
    true
}
fn report(req, title) {
    let label = req.label;
    req.label = title + label.sub_string(label.index_of(":") + 1);
    table.add(req);
}
