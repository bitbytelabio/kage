// Rewrite Host header: same server, another virtual host; edit both names.
fn on_request(req) {
    if req.host == "foo.example.org" {
        req.set_header("Host", "bar.example.org");
    }
}
