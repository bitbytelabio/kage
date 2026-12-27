// HTTP/1.1 race (last-byte sync): 20 copies of target.req (no %s; fewer if the run may not have 20 in flight) over as many connections, each holding its final byte until the gate opens. If at least two were accepted, sends it once more alone. Prints one JSON verdict line last: shown (accepted at least twice where the limit refuses otherwise), not_shown or doubt; answers are judged by status only.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 20, max_retries_per_request: 0 });
    let copies = engine.max_gated;
    if copies < 2 { throw "race: this run may have only one request in flight, so nothing can race"; }
    if copies > 20 { copies = 20; }
    engine.set_state("copies", copies);
    engine.set_state("seen", #{ accepted: 0, refused: 0, unclear: 0 });
    for i in 0..copies { engine.queue(target.req, (), #{ gate: "race1" }); }
    engine.open_gate("race1");
}

fn handle_response(req, interesting) {
    table.add(req);
    let engine = req.engine;
    let seen = engine.state("seen");
    // The page behind a followed redirect does not tell what became of the request.
    let answer = if req.redirects == 0 { race_answer(req.status) } else { "unclear" };
    seen[answer] += 1;
    engine.set_state("seen", seen);
    if seen.accepted + seen.refused + seen.unclear < engine.state("copies") { return; }

    let repeat = ();
    if seen.accepted >= 2 {
        let again = engine.send(target.req, (), #{ label: "repeat", repeat_of: "race1" });
        table.add(again);
        repeat = race_answer(again.status);
    }
    let verdict = race_verdict(seen.accepted, seen.refused, seen.unclear, repeat);
    print(`{"run_id":"${target.run_id}","gate":"race1","accepted":${seen.accepted},"refused":${seen.refused},"unclear":${seen.unclear},"repeat":${json_encode(repeat)},"verdict":"${verdict}"}`);
}
