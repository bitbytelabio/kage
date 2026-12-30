// Replay: target.req as captured (no %s) once; with one %s, each non-empty line of base_input (at most 50) goes into it once, in order, over one connection. Keeps every response, labelled with its value. For confirming a short list of known paths, IDs or header values, never a wordlist.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, requests_per_connection: 100, pipeline: false, max_retries_per_request: 0 });
    if !target.req.contains("%s") {
        if target.base_input.trim() != "" {
            throw "replay: target.req has no %s marker; pass point=<id> (the server marks the exchange) or put %s where the values go";
        }
        engine.queue(target.req, (), #{ label: "replay" });
        return;
    }
    let values = [];
    for line in target.base_input.split("\n") { let v = line; v.trim(); if v != "" { values.push(v); } }
    if values.len() == 0 { throw "replay: target.req has %s but base_input has no values"; }
    if values.len() > 50 {
        let first = [];
        for i in 0..50 { first.push(values[i]); }
        let request_call = #{ example: "replay", exchange_id: target.exchange_id, base_input: atk_join(first, "\n") };
        throw "replay: base_input holds more than 50 values (max 50 per run); split into runs of 50, first call: " + json_encode(request_call);
    }
    for v in values { engine.queue(target.req, v, #{ label: v }); }
}
fn handle_response(req, interesting) { table.add(req); }
