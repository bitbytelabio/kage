// Add spoofed CORS origin: edit the origin, then check Access-Control-Allow-Origin in responses.
fn on_request(req) {
    req.set_header("Origin", "https://" + hex_encode(random_bytes(5)) + ".example");
}
