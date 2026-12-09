// Leaked secrets in a response: cloud keys, private keys, high-entropy assignments, JWTs.
fn rules() {
    [
        #{ id: "secret.aws_key", name: "AWS access key disclosed", severity: "high", confidence: "certain",
           background: "A response contains an AWS access key id. Together with its secret key it grants API access to the AWS account it belongs to.",
           remediation: "Rotate the key and remove it from responses; serve cloud credentials only to back-end services.",
           cwe: [798, 200], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.private_key", name: "Private key disclosed", severity: "high", confidence: "certain",
           background: "A response contains a PEM private key. Anyone holding it can impersonate its owner or decrypt traffic protected by it.",
           remediation: "Revoke and replace the key pair, and remove the key from anything the server serves.",
           cwe: [321, 200], references: ["https://cwe.mitre.org/data/definitions/321.html"] },
        #{ id: "secret.gcp_key", name: "Google API key disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a Google API key. Keys without API and referrer restrictions can be abused for billable or data-exposing calls.",
           remediation: "Restrict the key to the APIs and referrers that need it, or rotate it and keep it server-side.",
           cwe: [798], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.assignment", name: "Hard-coded secret disclosed", severity: "medium", confidence: "tentative",
           background: "A response assigns a high-entropy value to a secret-like name (api_key, secret, token, password). It may be a live credential.",
           remediation: "Rotate the value if it is a credential and stop sending secrets to clients.",
           cwe: [798, 200], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.jwt", name: "JSON Web Token disclosed", severity: "low", confidence: "tentative",
           background: "A response body contains a JSON Web Token. Tokens exposed outside their intended channel can be replayed to act as their subject.",
           remediation: "Return tokens only to the client they belong to, keep them out of cacheable or shared responses, and keep their lifetime short.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
    ]
}
fn scan(ex) {
    let out = [];
    let pk_found = false;
    for part in [ex.resp_head, ex.resp_body] {
        for m in regex_find_all(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, part) {
            out.push(#{ rule: "secret.aws_key", severity: "high", title: "AWS access key id in a response", evidence: mask_secret(m), dedup_key: m, marker: m });
        }
        if !pk_found {
            let pk = regex_find(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`, part);
            if type_of(pk) == "string" {
                pk_found = true;
                out.push(#{ rule: "secret.private_key", severity: "high", title: "Private key in a response", evidence: pk, dedup_key: ex.url_template, marker: pk });
            }
        }
        for m in regex_find_all(`\bAIza[0-9A-Za-z_-]{35}\b`, part) {
            out.push(#{ rule: "secret.gcp_key", severity: "medium", title: "Google API key in a response", evidence: mask_secret(m), dedup_key: m, marker: m });
        }
        for c in regex_captures_all(`(?i)["']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token|passw(?:or)?d)["']?\s*[:=]\s*["']([A-Za-z0-9/+_\-.]{16,})["']`, part) {
            let name = c[1];
            let value = c[2];
            if shannon_entropy(value) < 3.5 { continue; }
            out.push(#{ rule: "secret.assignment", severity: "medium", title: "Hard-coded " + name + " in a response", evidence: name + "=" + mask_secret(value), dedup_key: value, marker: value });
        }
    }
    let jwt = regex_find(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, ex.resp_body);
    if type_of(jwt) == "string" {
        out.push(#{ rule: "secret.jwt", severity: "low", title: "JWT in a response body", evidence: mask_secret(jwt), dedup_key: ex.url_template, marker: jwt });
    }
    out
}
