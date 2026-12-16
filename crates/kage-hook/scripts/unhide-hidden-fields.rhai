// Unhide hidden form fields in HTML responses (runs on uncompressed bodies: add "Require non-compressed responses").
fn on_response(req, resp) {
    let ct = resp.get_header("Content-Type");
    if ct == () || !ct.to_lower().contains("html") {
        return;
    }
    let body = resp.body_text;
    let out = regex_replace_all(`(?i)(<input\b[^>]*?\btype\s*=\s*)["']?hidden["']?`, body, "${1}\"text\"");
    if out != body {
        resp.body_text = out;
    }
}
