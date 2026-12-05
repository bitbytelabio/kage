fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
    for word in read_lines("/usr/share/dict/words") { engine.queue(target.req, word); }
}
fn handle_response(req, interesting) { if req.status != 404 { table.add(req); } }
