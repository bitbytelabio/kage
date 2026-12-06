// HTTP/1.1 race (last-byte sync): 20 copies of target.req (no %s) over 20 connections, each holding its final byte until the gate opens.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 20 });
    for i in 0..20 { engine.queue(target.req, (), #{ gate: "race1" }); }
    engine.open_gate("race1");
}
fn handle_response(req, interesting) { table.add(req); }
