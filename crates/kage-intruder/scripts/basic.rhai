// Content discovery: every wordlists.common entry into the %s of target.req (e.g. GET /%s HTTP/1.1); keeps responses that are not 404.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
    for word in wordlists.common { engine.queue(target.req, word); }
}
fn handle_response(req, interesting) { if req.status != 404 { table.add(req); } }
