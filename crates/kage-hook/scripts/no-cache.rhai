// Require non-cached response: drops the conditional headers so the server sends a full body.
fn on_request(req) {
    req.del_header("If-Modified-Since");
    req.del_header("If-None-Match");
}
