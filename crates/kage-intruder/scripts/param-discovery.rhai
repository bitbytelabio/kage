// Hidden parameter discovery: every wordlists.params name into the %s of target.req (e.g. GET /?%s=1 HTTP/1.1); keeps responses unlike a random-name baseline.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100 });
    for i in 3..8 { engine.queue(target.req, randstr(i), #{ learn: 1 }); }
    for name in wordlists.params { engine.queue(target.req, name); }
}
fn handle_response(req, interesting) { if interesting { table.add(req); } }
