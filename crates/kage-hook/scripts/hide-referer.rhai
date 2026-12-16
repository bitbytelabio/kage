// Hide Referer header.
fn on_request(req) {
    req.del_header("Referer");
}
