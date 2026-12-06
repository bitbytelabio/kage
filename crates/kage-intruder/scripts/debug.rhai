// Connectivity check: target.req (no %s) three times, a new connection each, no retries; read the log and each row's error.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, requests_per_connection: 1, pipeline: false, max_retries_per_request: 0 });
    for i in 0..3 { engine.queue(target.req); }
}
fn handle_response(req, interesting) { table.add(req); }
