fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, engine: "http2" });
    for i in 0..20 { engine.queue(target.req, (), #{ gate: "race1" }); }
    engine.open_gate("race1");
}
fn handle_response(req, interesting) { table.add(req); }
