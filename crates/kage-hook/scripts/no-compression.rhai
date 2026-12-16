// Require non-compressed responses: response hooks skip encoded bodies, so pair this with body rewrites.
fn on_request(req) {
    req.del_header("Accept-Encoding");
}
