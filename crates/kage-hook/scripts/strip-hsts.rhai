// Remove HSTS headers.
fn on_response(req, resp) {
    resp.del_header("Strict-Transport-Security");
}
