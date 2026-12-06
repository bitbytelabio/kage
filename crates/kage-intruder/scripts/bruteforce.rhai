// Brute force: the first 20000 words of wordlists.bruteforce (a ... z, aa, ab, ...) into the %s of target.req; keeps responses that are not 404.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
    let seed = 0;
    let left = 20000;
    while left > 0 {
        let batch = wordlists.bruteforce.generate(seed, if left < 5000 { left } else { 5000 });
        seed = batch.next;
        left -= batch.words.len();
        for word in batch.words { engine.queue(target.req, word); }
    }
}
fn handle_response(req, interesting) { if req.status != 404 { table.add(req); } }
