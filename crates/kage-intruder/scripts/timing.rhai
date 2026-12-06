// Timing comparison: target.base_input against a random value in the %s of target.req, 20 gated pairs in alternating order; completed() prints Confidence/Split/Bias and median TTFBs to the log.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 2, requests_per_connection: 100 });
    for i in 0..20 {
        let gate = `pair${i}`;
        if i % 2 == 1 {
            engine.queue(target.req, target.base_input, #{ gate: gate, label: "left-first" });
            engine.queue(target.req, "$randomplz", #{ gate: gate, label: "right-second" });
        } else {
            engine.queue(target.req, "$randomplz", #{ gate: gate, label: "right-first" });
            engine.queue(target.req, target.base_input, #{ gate: gate, label: "left-second" });
        }
        engine.open_gate(gate);
        sleep(200);
    }
}
fn handle_response(req, interesting) { table.add(req); }
fn completed(requests) {
    let left = []; let right = [];
    let left_first = 0; let right_first = 0; let first_won = 0; let second_won = 0;
    for req in requests {
        if req.order == 0 {
            if req.label.ends_with("first") { first_won += 1; } else { second_won += 1; }
        }
        if req.label.starts_with("left") {
            left.push(req.time);
            if req.order == 0 { left_first += 1; }
        } else {
            right.push(req.time);
            if req.order == 0 { right_first += 1; }
        }
    }
    if left_first + right_first == 0 || left.len() == 0 || right.len() == 0 {
        print("Timing: no answered pairs");
        return;
    }
    left.sort(); right.sort();
    let low = if left_first < right_first { left_first } else { right_first };
    let confidence = 100 - low * 200 / (left_first + right_first);
    print(`Confidence: ${confidence}%  Split: [${left_first}|${right_first}]  Bias: [${first_won}|${second_won}]  Median TTFB us: [${left[left.len() / 2]}|${right[right.len() / 2]}]`);
}
