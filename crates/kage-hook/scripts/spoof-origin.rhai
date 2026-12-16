// Add spoofed CORS origin: edit the origin, then check Access-Control-Allow-Origin in responses.
fn on_request(req) {
    req.set_header("Origin", "https://evil.example");
}
