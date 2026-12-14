// Server-side prototype pollution (CWE-1321): a JSON body's __proto__ changes a property the
// response reflects, and setting it back changes the response again.

fn inject(body, v) {
    let b = body;
    b.trim();
    let head = b.sub_string(0, b.len() - 1);
    let inner = head.sub_string(1);
    inner.trim();
    let sep = if inner == "" { "" } else { "," };
    head + sep + "\"__proto__\":{\"status\":" + v + "}}"
}

fn shows(r, status) {
    r.status == status || r.body.contains("\"statusCode\":" + status)
}

fn check(ex) {
    let found = [];
    if kg_strength() == "low" || !["POST", "PUT", "PATCH"].contains(ex.method) {
        return found;
    }
    let body = history.request(ex.id).body;
    let trimmed = body;
    trimmed.trim();
    if !trimmed.starts_with("{") || !trimmed.ends_with("}") {
        return found;
    }
    scan.probe(ex.id, "", "", #{body: inject(body, "510")});
    let r1 = scan.probe(ex.id, "", "", #{body: "{,}"});
    if !shows(r1, 510) {
        return found;
    }
    // The polluted default reached an unrelated request: undo it, then check it is gone.
    scan.probe(ex.id, "", "", #{body: inject(body, "0")});
    let r2 = scan.probe(ex.id, "", "", #{body: "{,}"});
    if shows(r2, 510) {
        // Still 510 after the reset: the value is the parser's own default, not pollution.
        return found;
    }
    found.push(kg_req_issue("proto-pollution", "Server-side prototype pollution", "high", "firm", r1,
        "{\"__proto__\":{\"status\":510}} made an unrelated request answer " + r1.status + ", resetting it did not",
        "A __proto__ key in the JSON body changed a property of a fresh object in a later request, so objects created by the framework inherit attacker-controlled values (privilege and authentication bypasses follow).",
        "1321", "Reject __proto__, constructor and prototype keys in JSON input, and build objects with Object.create(null) or a schema that ignores unknown keys."));
    found
}
