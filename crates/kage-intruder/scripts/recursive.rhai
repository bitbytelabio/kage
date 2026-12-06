// Recursive content discovery: wordlists.common into the %s of target.req (e.g. GET /%s HTTP/1.1), then wordlists.common again under every top-level hit; keeps responses that are not 404.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, max_queue_size: 0 });
    for word in wordlists.common { engine.queue(target.req, word); }
}
fn handle_response(req, interesting) {
    if req.status == 404 { return; }
    table.add(req);
    let base = req.words[0];
    if req.status == 0 || base.contains("/") { return; }
    let engine = req.engine;
    for word in wordlists.common { engine.queue(req.template, base + "/" + word); }
}
