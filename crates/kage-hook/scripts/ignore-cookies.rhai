// Ignore cookies: drops Set-Cookie so the browser keeps its current session.
fn on_response(req, resp) {
    resp.del_header("Set-Cookie");
}
