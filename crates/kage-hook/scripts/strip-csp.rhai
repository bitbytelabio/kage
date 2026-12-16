// Remove Content-Security-Policy headers, enforced and report-only.
fn on_response(req, resp) {
    resp.del_header("Content-Security-Policy");
    resp.del_header("Content-Security-Policy-Report-Only");
}
