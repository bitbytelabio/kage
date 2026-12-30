// Micro-crawl: requests / and wordlists.crawl_seeds, then follows paths found in text responses, up to 500 requests; each request carries ?z=<canary>, and rows reflecting it get " reflection" added to the label. Keeps target.req's headers, replaces its request line and drops its body.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5, requests_per_connection: 100, max_queue_size: 0 });
    engine.set_state("seen", #{});
    engine.set_state("count", 0);
    engine.set_state("canary", randstr());
    engine.set_state("pname", atk_word(5));
    let template = crawl_template(target.req);
    queue_path(engine, template, "/");
    for word in wordlists.crawl_seeds {
        queue_path(engine, template, if word.starts_with("/") { word } else { "/" + word });
    }
}
fn crawl_template(req) {
    let line_end = req.index_of("\r\n");
    let head_end = req.index_of("\r\n\r\n");
    if head_end < 0 { head_end = req.len(); }
    let first = req.sub_string(0, line_end).split(" ");
    "GET %s " + first[first.len() - 1] + req.sub_string(line_end, head_end - line_end) + "\r\n\r\n"
}
fn queue_path(engine, template, path) {
    let count = engine.state("count");
    if count >= 500 { return; }
    let dedup = path.split("?")[0];
    let seen = engine.state("seen");
    if dedup in seen { return; }
    seen[dedup] = true;
    engine.set_state("seen", seen);
    engine.set_state("count", count + 1);
    let sep = if path.contains("?") { "&" } else { "?" };
    engine.queue(template, path + sep + engine.state("pname") + "=" + engine.state("canary"), #{ label: dedup });
}
fn wants_links(head) {
    for line in head.split("\r\n") {
        let l = line.to_lower();
        if l.starts_with("content-type:") {
            return l.contains("text/html") || l.contains("text/plain") || l.contains("javascript") || l.contains("xml");
        }
    }
    true
}
fn handle_response(req, interesting) {
    if req.status == 0 { return; }
    let engine = req.engine;
    let response = req.response;
    let head_end = response.index_of("\r\n\r\n");
    if head_end >= 0 && wants_links(response.sub_string(0, head_end)) {
        let body = response.sub_string(head_end + 4);
        for m in regex_find_all("(?:^|[^/])/[A-Za-z0-9._~-][A-Za-z0-9._~/%+:-]*(?:\\?[^\\s\"'<>]*)?", body) {
            queue_path(engine, req.template, if m.starts_with("/") { m } else { m.sub_string(1) });
        }
    }
    if req.status != 404 {
        if response.contains(engine.state("canary")) { req.label = req.label + " reflection"; }
        table.add(req);
    }
}
