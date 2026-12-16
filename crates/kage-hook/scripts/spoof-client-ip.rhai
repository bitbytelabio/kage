// Spoof client IP: sets the forwarding headers apps trust for the client address.
fn on_request(req) {
    let ip = "127.0.0.1";
    for name in ["X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "True-Client-IP"] {
        req.set_header(name, ip);
    }
}
