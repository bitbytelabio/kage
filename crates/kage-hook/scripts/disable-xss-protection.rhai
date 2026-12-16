// Disable browser XSS protection.
fn on_response(req, resp) {
    resp.set_header("X-XSS-Protection", "0");
}
