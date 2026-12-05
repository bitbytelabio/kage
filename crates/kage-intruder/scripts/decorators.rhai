fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
    for x in 10..20 { engine.queue(target.req, x); }
}
fn handle_response(req, interesting) { table.add(req); }
fn decorators() { #{ match_status: [200], unique_size: 1 } }
