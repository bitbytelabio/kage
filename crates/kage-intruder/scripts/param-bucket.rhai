// Param Miner parameter guessing in buckets: the %s of target.req takes name=1 pairs (GET /?%s HTTP/1.1 or a form body); wordlists.params goes out 32 names per request, and buckets answered unlike a random-name baseline are halved down to one name (the label).
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100, max_queue_size: 0 });
    engine.set_state("learnt", 0);
    // Baselines differ in length and punctuation as real buckets do, so a page echoing the query teaches the baseline to ignore its word count.
    for i in 0..5 {
        let names = [];
        for j in 0..32 {
            let tail = if j < i * 3 { "_x" } else { "" };
            names.push(randstr(4 + (i + j) % 6, false) + tail);
        }
        engine.queue(target.req, pairs(names), #{ learn: 1, label: "baseline" });
    }
    while engine.state("learnt") < 5 { sleep(20); }
    let bucket = [];
    for name in wordlists.params {
        bucket.push(name);
        if bucket.len() == 32 {
            engine.queue(target.req, pairs(bucket));
            bucket = [];
        }
    }
    if !bucket.is_empty() { engine.queue(target.req, pairs(bucket)); }
}
fn pairs(names) {
    let out = "";
    for name in names {
        if out != "" { out += "&"; }
        out += name + "=1";
    }
    out
}
fn handle_response(req, interesting) {
    let engine = req.engine;
    if req.label == "baseline" {
        engine.set_state("learnt", engine.state("learnt") + 1);
        return;
    }
    if !interesting || req.status == 0 { return; }
    let names = [];
    for pair in req.words[0].split("&") { names.push(pair.sub_string(0, pair.len() - 2)); }
    if names.len() == 1 {
        req.label = names[0];
        table.add(req);
        return;
    }
    let half = names.len() / 2;
    engine.queue(req.template, pairs(names.extract(0, half)));
    engine.queue(req.template, pairs(names.extract(half)));
}
