// Param Miner header guessing: %s alone on a header line of target.req takes each wordlists.headers entry with a canary value. Keeps responses unlike a random-header baseline and those reflecting the canary (" reflection" in the label).
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100 });
    let canary = "zwrtxqva" + randstr(6);
    let host = target.endpoint.split("://")[1];
    // Param Miner's boring headers: they change the request itself, so every response would differ.
    let boring = ["accept", "accept-encoding", "accept-language", "action", "authorization", "cf-connecting-ip", "connection", "content-encoding", "content-length", "content-range", "content-type", "cookie", "date", "expect", "host", "if", "if-match", "if-modified-since", "if-unmodified-since", "keep-alive", "proxy", "range", "referer", "trailer", "transfer-encoding", "upgrade", "user-agent", "vary"];
    engine.set_state("canary", canary);
    engine.set_state("echo", false);
    engine.set_state("learnt", 0);
    for i in 0..5 { engine.queue(target.req, "x-" + randstr(6 + i, false) + ": " + canary, #{ learn: 1, label: "baseline" }); }
    while engine.state("learnt") < 5 { sleep(20); }
    for entry in wordlists.headers {
        // name, or name~value template with %s for the canary and %h for the host.
        let parts = entry.split("~");
        let name = parts[0];
        if name in boring { continue; }
        let value = if parts.len() > 1 { parts[1] } else { "%s" };
        value.replace("%s", canary);
        value.replace("%h", host);
        engine.queue(target.req, name + ": " + value, #{ label: name });
    }
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    let reflected = req.response.contains(engine.state("canary"));
    if req.label == "baseline" {
        // A page echoing every header makes reflection meaningless.
        if reflected { engine.set_state("echo", true); }
        engine.set_state("learnt", engine.state("learnt") + 1);
    } else if req.status == 0 {
        return;
    } else if reflected && !engine.state("echo") {
        req.label = req.label + " reflection";
        table.add(req);
    } else if interesting {
        table.add(req);
    }
}
