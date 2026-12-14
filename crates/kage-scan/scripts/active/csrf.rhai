// Cross-site request forgery (CWE-352): a state-changing request whose anti-CSRF token is not
// checked, or that has no token and accepts a foreign Origin.

fn token_names() {
    "(?i)(csrf|xsrf|_token$|^token$|authenticity_token|requestverificationtoken|anti.?forgery|nonce)"
}

fn accepted(base, r) {
    r.status == base.status && kg_similar(base, r) >= 0.95
}

fn check(ex) {
    let found = [];
    if !["POST", "PUT", "PATCH", "DELETE"].contains(ex.method) {
        return found;
    }
    if kg_req_header(ex, "cookie") == "" || kg_req_header(ex, "authorization") != "" {
        return found;
    }
    let base = scan.probe(ex.id);
    if base.status >= 400 {
        return found;
    }
    let remediation = "Require a per-session anti-CSRF token checked on every state-changing request, or validate Origin/Referer; mark session cookies SameSite=Lax or Strict.";
    // A token point: replacing it with garbage must be refused.
    let tokens = [];
    for p in kg_points(ex, 60) {
        if ["form", "json", "multipart", "query", "header"].contains(p.kind) && regex_is_match(token_names(), p.name) && p.value.len() >= 8 {
            tokens.push(p);
        }
    }
    let has_token = tokens.len() > 0;
    for p in tokens {
        let garbage = "kg" + kg_token() + kg_token();
        let r = scan.probe(ex.id, p.id, garbage);
        if accepted(base, r) {
            let hit = kg_issue("csrf-token-not-verified", "Anti-CSRF token not verified", "medium", "firm", p, r,
                "token replaced by " + garbage + " was accepted",
                "A garbage anti-CSRF token left the request accepted, so the token is not checked and any site can submit this request for a logged-in user.",
                "352", remediation);
            found.push(hit);
            return found;
        }
    }
    for name in ["X-CSRF-Token", "X-XSRF-Token", "X-CSRFToken", "CSRF-Token"] {
        if kg_req_header(ex, name) == "" {
            continue;
        }
        has_token = true;
        let r = scan.probe(ex.id, "", "", #{del_header: [name]});
        if accepted(base, r) {
            found.push(kg_req_issue("csrf-token-not-verified", "Anti-CSRF header not verified", "medium", "firm", r,
                name + " removed → " + r.status + ", response unchanged",
                "The request is accepted without its anti-CSRF header, so a cross-site form can submit it for a logged-in user.",
                "352", remediation));
            return found;
        }
    }
    // A token that is verified protects the request; the probes below would carry it.
    if has_token {
        return found;
    }
    // No token at all: a foreign Origin must be refused. Only a simple request (a POST a
    // cross-site form can send) gets there without a preflight; PUT/PATCH/DELETE cannot.
    if ex.method != "POST" {
        return found;
    }
    let ct = kg_req_header(ex, "content-type").to_lower();
    if !(ct.contains("application/x-www-form-urlencoded") || ct.contains("multipart/form-data") || ct.contains("text/plain")) {
        // JSON needs a text/plain request first, which is what a cross-site form can send.
        let wanted = ["Content-Type: text/plain"];
        let plain = scan.probe(ex.id, "", "", #{set_header: wanted});
        if !accepted(base, plain) {
            return found;
        }
        let header = ["Content-Type: text/plain", "Origin: https://" + kg_token() + ".example", "Referer: https://" + kg_token() + ".example/"];
        let foreign = scan.probe(ex.id, "", "", #{set_header: header});
        if accepted(plain, foreign) {
            found.push(kg_req_issue("csrf", "Cross-site request forgery (no token, foreign Origin accepted)", "medium", "tentative", foreign,
                "a cross-site text/plain request with a foreign Origin was accepted",
                "The state-changing request has no anti-CSRF token and accepts a foreign Origin, and text/plain is a simple request no browser preflights: any site can submit it.",
                "352", remediation));
        }
        return found;
    }
    let t = kg_token();
    let foreign = scan.probe(ex.id, "", "", #{set_header: ["Origin: https://" + t + ".example", "Referer: https://" + t + ".example/"]});
    if accepted(base, foreign) {
        found.push(kg_req_issue("csrf", "Cross-site request forgery (no token, foreign Origin accepted)", "medium", "tentative", foreign,
            "a form request with a foreign Origin was accepted",
            "The state-changing request has no anti-CSRF token and accepts a foreign Origin, so any site can submit it for a logged-in user.",
            "352", remediation));
    }
    found
}
