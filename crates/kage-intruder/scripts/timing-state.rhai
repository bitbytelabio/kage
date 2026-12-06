// Username timing: 20 random-value benchmarks, then wordlists.usernames into the %s of target.req over one connection; keeps names answered over 10 ms slower than the slowest benchmark.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, requests_per_connection: 100 });
    engine.set_state("base_times", []);
    for i in 0..20 { engine.queue(target.req, randstr(i + 1), #{ label: "benchmark" }); }
    for name in wordlists.usernames { engine.queue(target.req, name); }
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    let times = engine.state("base_times");
    if req.label == "benchmark" {
        times.push(req.time);
        engine.set_state("base_times", times);
    } else if times.len() > 0 {
        let slowest = times[0];
        for t in times { if t > slowest { slowest = t; } }
        if req.time > slowest + 10000 { table.add(req); }
    }
}
