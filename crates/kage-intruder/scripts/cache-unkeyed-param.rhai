// Param Miner unkeyed parameter: target.req is a GET with two %s, the tested parameter's value then a cache-buster value (GET /?utm_content=%s&cb=%s). Poisons with a canary; keeps the poison and the later request that still shows it, labelled by what the cache key ignores (this parameter or the whole query string).
fn queue_requests(target, wordlists) {
    if target.req.starts_with("P") { throw "cache-unkeyed-param: target.req must be a GET"; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, requests_per_connection: 100 });
    engine.set_state("canary", randstr(10, false));
    engine.set_state("other", randstr(10, false));
    engine.set_state("buster", randstr(10));
    engine.queue(target.req, [engine.state("canary"), engine.state("buster")], #{ label: "poison" });
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    let canary = engine.state("canary");
    let other = engine.state("other");
    let buster = engine.state("buster");
    let poisoned = req.response.contains(canary);
    if req.label == "poison" {
        if !poisoned {
            print("cache-unkeyed-param: the value is not reflected");
            return;
        }
        engine.set_state("first", req);
        for i in 0..5 { engine.queue(req.template, [canary, buster], #{ label: "repeat" }); }
        engine.queue(req.template, [other, buster], #{ label: "victim" });
    } else if req.label == "victim" && poisoned {
        engine.set_state("hit", req);
        // A fresh cache buster tells a blacklisted parameter from an unkeyed query string.
        engine.queue(req.template, [other, buster + "2"], #{ label: "victim2" });
    } else if req.label == "victim2" {
        let hit = if poisoned { req } else { engine.state("hit") };
        let title = if poisoned { "Web Cache Poisoning: Query string unkeyed?" } else { "Web Cache Poisoning: Query param blacklist" };
        if engine.state("hit").response.contains(other) { title += " (internal cache poisoning?)"; }
        hit.label = title;
        table.add(engine.state("first"));
        table.add(hit);
    }
}
