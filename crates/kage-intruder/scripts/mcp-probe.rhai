// Read-only MCP server probe: initialize, tools/list, resources/list, prompts/list and an
// optional single tools/call over Streamable HTTP JSON-RPC. base_input: optional tool=<name>,
// call=<JSON arguments>, max-requests=10. The exchange is the POST to the MCP endpoint.
// Verdict: confirmed (tools/resources/prompts or tool result seen), not_shown (server refuses or
// lists nothing) or open (protocol/SSE problem).
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let method = atk_req_method(req0);
    if method == "DELETE" { throw "mcp-probe: DELETE is never sent"; }
    if !atk_has(lines, "allow-write") && method != "POST" && method != "GET" {
        throw "mcp-probe: the exchange should be the POST (or GET SSE) to the MCP endpoint";
    }
    let max = parse_int(atk_opt(lines, "max-requests", "10"));
    if max > 10 { max = 10; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 30 });
    engine.set_state("sent", 0);
    let unsent = [];
    let init = rpc_req(req0, 1, "initialize", #{ protocolVersion: "2025-03-26", capabilities: #{}, clientInfo: #{ name: "probe", version: "1.0" } });
    let r = atk_send(engine, init, "initialize");
    if r.status == 0 { return finish(engine, "open", "no response from the MCP endpoint", [], [], 10); }
    if atk_block(http_body(r.response)) { return finish(engine, "open", "the endpoint answered with a filter block page", [], [], 10); }
    if r.status == 401 || r.status == 403 { return finish(engine, "not_shown", "the MCP endpoint refused the request (status " + r.status + ")", [], [], 10); }
    let session = atk_header(r.response, "Mcp-Session-Id");
    let init_json = rpc_json(http_body(r.response));
    if init_json == () { return finish(engine, "open", "initialize answer is not JSON-RPC (SSE or web page; use the Browser or traffic tools)", [], [], 10); }
    if "error" in init_json.keys() && init_json.error != () {
        return finish(engine, "open", "initialize answered with an error: " + atk_short(`${init_json.error}`, 120), [], [], 10);
    }
    if session != "" { req0 = http_set_header(req0, "Mcp-Session-Id", session); }
    // notifications/initialized (no id, no response expected)
    if atk_budget(engine, max) {
        let note = http_set_body(req0, json_encode(#{ jsonrpc: "2.0", method: "notifications/initialized" }));
        atk_send(engine, http_set_header(note, "Content-Length", `${json_encode(#{ jsonrpc: "2.0", method: "notifications/initialized" }).len()}`), "initialized");
    }
    let items = 0;
    let lists = [];
    let id = 2;
    for m in ["tools/list", "resources/list", "prompts/list"] {
        if !atk_budget(engine, max) { unsent.push(m); continue; }
        let req = rpc_req(req0, id, m, #{});
        let rr = atk_send(engine, req, m);
        id += 1;
        let js = rpc_json(http_body(rr.response));
        if js == () || ("error" in js.keys() && js.error != ()) { continue; }
        let result = js.result;
        if type_of(result) == "map" {
            for k in ["tools", "resources", "resourceTemplates", "prompts"] {
                if k in result.keys() && type_of(result[k]) == "array" {
                    items += result[k].len();
                    if result[k].len() > 0 { lists.push(m + ":" + result[k].len()); }
                }
            }
        }
    }
    let tool = atk_opt(lines, "tool", "");
    let call_res = ();
    if tool != "" {
        if !atk_budget(engine, max) { unsent.push("tools/call"); }
        else {
            let args = kvs_json(atk_opt(lines, "call", "{}"));
            let req = rpc_req(req0, id, "tools/call", #{ name: tool, arguments: args });
            let rr = atk_send(engine, req, "tools/call");
            let js = rpc_json(http_body(rr.response));
            if js != () && !("error" in js.keys() && js.error != ()) { call_res = js.result; }
        }
    }
    if items > 0 || call_res != () {
        return finish(engine, "confirmed", "the MCP server exposed " + items + " item(s)" + (if call_res != () { " and answered tools/call" } else { "" }), lists, unsent, 10);
    }
    finish(engine, "not_shown", "the MCP server initialized but listed no tools, resources or prompts", [], unsent, 10);
}

fn handle_response(req, interesting) {}

fn rpc_req(req0, id, method_name, params) {
    let msg = #{ jsonrpc: "2.0", id: id, method: method_name, params: params };
    let body = json_encode(msg);
    let out = http_set_body(req0, body);
    out = http_set_header(out, "Content-Type", "application/json");
    out = http_set_header(out, "Accept", "application/json, text/event-stream");
    http_set_header(out, "Content-Length", `${body.len()}`)
}

fn rpc_json(body) {
    let text = body;
    let pos = text.index_of("data:");
    if pos >= 0 {
        let line = text.sub_string(pos + 5).split("\n")[0];
        line.trim();
        try { return json_decode(line); } catch { return (); }
    }
    try { return json_decode(text); } catch { return (); }
}

fn kvs_json(raw) {
    let out = #{};
    if raw == "" || raw == "{}" { return out; }
    try { out = json_decode(raw); } catch { out = #{}; }
    if type_of(out) != "map" { out = #{}; }
    out
}

fn finish(engine, verdict, reason, lists, unsent, max) {
    let next = atk_next("fuzz-params", "list");
    print(json_encode(#{
        verdict: verdict, reason: reason, lists: lists, sent: engine.state("sent"),
        max_sent: max, unsent: unsent, next: next
    }));
    print(json_encode(#{
        verdict: verdict, reason: atk_short(reason, 28), sent: engine.state("sent"),
        unsent: unsent, next: next
    }));
}
