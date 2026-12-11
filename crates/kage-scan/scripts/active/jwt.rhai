// JSON Web Tokens (CWE-347, CWE-521): a weak HMAC secret, a signature that is not verified,
// and a token accepted with alg=none.

fn jwt_re() {
    "^eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$"
}

fn remediation() {
    "Verify every token's signature with a fixed algorithm allow-list (never the token's own alg), reject alg=none, and use a long random HMAC key."
}

fn secrets() {
    [
        "secret", "secret123", "password", "123456", "12345678", "changeme", "change_me",
        "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "jwt", "jwtsecret",
        "jwt_secret", "jwt-secret", "secretkey", "secret_key", "secret-key", "mysecret", "my_secret",
        "supersecret", "super-secret", "s3cr3t", "key", "private", "privatekey", "test", "testing",
        "admin", "default", "qwerty", "letmein", "token", "auth", "shhhhh", "keyboard cat", "hello",
        "abc123", "1234567890", "development", "dev", ""
    ]
}

// The token `loc` replaced by `tok` (a header location when its point is empty).
fn send_tok(ex, loc, tok) {
    if loc.point == "" {
        scan.probe(ex.id, "", "", #{set_header: ["Authorization: Bearer " + tok]})
    } else {
        scan.probe(ex.id, loc.point, tok)
    }
}

fn accepted(base, r) {
    r.status == base.status && kg_similar(base, r) >= 0.95
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status >= 400 {
        return found;
    }
    let locs = [];
    let auth = kg_req_header(ex, "authorization");
    if auth.to_lower().starts_with("bearer ") {
        let tok = auth.sub_string(7);
        if regex_is_match(jwt_re(), tok) {
            locs.push(#{point: "", tok: tok, where: "Authorization header"});
        }
    }
    for p in kg_points(ex, 60) {
        if regex_is_match(jwt_re(), p.value) {
            locs.push(#{point: p.id, tok: p.value, where: p.kind + " " + p.name});
        }
    }
    if locs.len() == 0 {
        return found;
    }
    let t = kg_token();
    for loc in locs {
        let ok = true;
        let d = ();
        try {
            d = jwt_decode(loc.tok);
        } catch (e) {
            ok = false;
        }
        if !ok {
            continue;
        }
        // A dictionary HMAC key signs the token's signing input to the same signature.
        let alg = if "alg" in d.header { "" + d.header.alg } else { "" };
        let digest = "";
        if alg == "HS256" { digest = "sha256"; } else if alg == "HS384" { digest = "sha384"; } else if alg == "HS512" { digest = "sha512"; }
        if digest != "" {
            for s in secrets() {
                if hex_encode(hmac(s, d.signing_input, digest)) == hex_encode(d.signature) {
                    found.push(kg_req_issue("jwt-weak-secret", "JWT signed with a guessable secret", "high", "certain", base,
                        "secret " + json_encode(s) + " signs the " + loc.where + " token",
                        "The token's HMAC verifies with a dictionary secret, so anyone can mint tokens for any user.",
                        "521", remediation()));
                    break;
                }
            }
        }
        // A control token is only accepted if this location does not check the token at all.
        if accepted(base, send_tok(ex, loc, "kg" + t)) {
            continue;
        }
        let parts = loc.tok.split(".");
        let forged = parts[0] + "." + parts[1] + "." + base64url_encode(random_bytes(32));
        let r_forged = send_tok(ex, loc, forged);
        if accepted(base, r_forged) {
            found.push(kg_req_issue("jwt-signature-not-verified", "JWT signature not verified", "high", "firm", r_forged,
                "a random signature kept the " + loc.where + " token accepted",
                "The server accepted the token with a random signature, so it decodes the token without verifying it: any user can be impersonated.",
                "347", remediation()));
            continue;
        }
        for a in ["none", "None", "NONE", "nOnE"] {
            let ok2 = true;
            let tok2 = "";
            try {
                let hdr = d.header;
                hdr.alg = a;
                tok2 = jwt_sign(hdr, d.payload, "");
            } catch (e) {
                ok2 = false;
            }
            if !ok2 {
                continue;
            }
            let r_none = send_tok(ex, loc, tok2);
            if accepted(base, r_none) {
                found.push(kg_req_issue("jwt-none-alg", "JWT accepted with alg=none", "high", "firm", r_none,
                    "a token with alg=" + a + " kept the " + loc.where + " token accepted",
                    "The server accepted an unsigned token whose header says alg=none, so tokens need no secret to forge.",
                    "347", remediation()));
                break;
            }
        }
    }
    found
}
