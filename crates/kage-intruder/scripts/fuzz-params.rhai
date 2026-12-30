// Fuzz every insertion point of target.req (query, form, JSON leaves, cookies, headers, path, nested base64/JSON); base_input lines are payloads, "only=id,id" limits the points, "list" only prints them. No %s marker.
fn queue_requests(target, wordlists) {
    let payloads = [];
    let only = [];
    let list_only = false;
    for raw in target.base_input.split("\n") {
        let line = raw;
        line.trim();
        if line == "" { continue; }
        if line == "list" { list_only = true; continue; }
        if line.starts_with("preset=") {
            let p = line.sub_string(7);
            if p == "probe" { for x in ["'", "''", "\\", "{{7*7}}", "\"", "<"] { payloads.push(x); } }
            else if p == "sql" { for x in ["' AND '1'='1", "' AND '1'='2", "'", "''", "1 AND 1=1", "1 AND 1=2"] { payloads.push(x); } }
            else if p == "transform" { for x in ["'", "\"", "\\", "<", "{{7*7}}", "${7*7}", "%u0027"] { payloads.push(x); } }
            else if p == "readers" { for x in ["../", "..%2f", "%2e%2e%2f", "....//", "/etc/hostname"] { payloads.push(x); } }
            continue;
        }
        if line.starts_with("only=") {
            for id in line.sub_string(5).split(",") {
                let id = id;
                id.trim();
                if id != "" { only.push(id); }
            }
            continue;
        }
        payloads.push(line);
    }
    if payloads.is_empty() {
        payloads = ["'", "\"", "\\", "<kg7>\"'", "{{7*7}}", "${7*7}", "../", "%00"];
    }
    let points = http_insertion_points(target.req);
    if !only.is_empty() {
        points = points.filter(|p| p.id in only);
    }
    print(`insertion points: ${points.len()}`);
    for p in points { print(`${p.id} = ${p.value}`); }
    if list_only { return; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 2, requests_per_connection: 50 });
    for p in points {
        for i in 0..3 {
            engine.queue(http_insert(target.req, p.id, randstr(6 + i)), [], #{ learn: 1, literal: true, label: p.id });
        }
        for w in payloads {
            engine.queue(http_insert(target.req, p.id, w), [], #{ literal: true, label: p.id + " <= " + w });
        }
    }
}
fn handle_response(req, interesting) { if interesting { table.add(req); } }
