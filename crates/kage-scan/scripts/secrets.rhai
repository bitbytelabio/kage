// Leaked secrets in a response: cloud keys, private keys, high-entropy assignments, JWTs.
fn scan(ex) {
    let out = [];
    let response = ex.resp_head + "\n" + ex.resp_body;
    for m in regex_find_all(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, response) {
        out.push(#{ rule: "secret.aws_key", severity: "high", title: "AWS access key id in a response", evidence: mask_secret(m), dedup_key: m });
    }
    let pk = regex_find(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`, response);
    if type_of(pk) == "string" {
        out.push(#{ rule: "secret.private_key", severity: "high", title: "Private key in a response", evidence: pk, dedup_key: ex.url_template });
    }
    for m in regex_find_all(`\bAIza[0-9A-Za-z_-]{35}\b`, response) {
        out.push(#{ rule: "secret.gcp_key", severity: "medium", title: "Google API key in a response", evidence: mask_secret(m), dedup_key: m });
    }
    for c in regex_captures_all(`(?i)["']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token|passw(?:or)?d)["']?\s*[:=]\s*["']([A-Za-z0-9/+_\-.]{16,})["']`, response) {
        let name = c[1];
        let value = c[2];
        if shannon_entropy(value) < 3.5 { continue; }
        out.push(#{ rule: "secret.assignment", severity: "medium", title: "Hard-coded " + name + " in a response", evidence: name + "=" + mask_secret(value), dedup_key: value });
    }
    let jwt = regex_find(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, ex.resp_body);
    if type_of(jwt) == "string" {
        out.push(#{ rule: "secret.jwt", severity: "low", title: "JWT in a response body", evidence: mask_secret(jwt), dedup_key: ex.url_template });
    }
    out
}
