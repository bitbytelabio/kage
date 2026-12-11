// CORS misconfiguration (CWE-942): the server reflects a foreign Origin, accepts null, or
// matches an origin by suffix or prefix; with credentials that is a cross-site data theft.

fn cred_of(r) { kg_header(r, "access-control-allow-credentials").to_lower() == "true" }

fn sev_of(r) { if cred_of(r) { "high" } else { "medium" } }

fn check(ex) {
    let found = [];
    let origin = kg_origin(ex);
    let at = origin.index_of("://");
    let scheme = if at < 0 { "https" } else { origin.sub_string(0, at) };
    let authority = if at < 0 { origin } else { origin.sub_string(at + 3) };
    let t = kg_token();
    let sent = "https://" + t + ".example";
    let r = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + sent]});
    let acao = kg_header(r, "access-control-allow-origin");
    let remediation = "Answer with an exact allow-list match (compare the parsed origin to known values) and never reflect the Origin header, especially not with Access-Control-Allow-Credentials.";
    if acao == sent {
        found.push(kg_req_issue("cors-arbitrary-origin", "CORS: arbitrary origin trusted", sev_of(r), "firm", r,
            "Origin: " + sent + " → Access-Control-Allow-Origin: " + acao + (if cred_of(r) { " (credentials)" } else { "" }),
            "The server reflects any Origin. It lets any site read this endpoint's responses" + (if cred_of(r) { " with the victim's cookies" } else { "" }) + ".",
            "942", remediation));
        return found;
    }
    let rn = scan.probe(ex.id, "", "", #{set_header: ["Origin: null"]});
    if kg_header(rn, "access-control-allow-origin") == "null" {
        found.push(kg_req_issue("cors-null-origin", "CORS: null origin trusted", sev_of(rn), "firm", rn,
            "Origin: null → Access-Control-Allow-Origin: null" + (if cred_of(rn) { " (credentials)" } else { "" }),
            "A sandboxed iframe or data: page sends Origin: null, so accepting it exposes the response to any attacker page.",
            "942", remediation));
        return found;
    }
    let suffix = scheme + "://" + authority + "." + t + ".example";
    let rs = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + suffix]});
    if kg_header(rs, "access-control-allow-origin") == suffix {
        found.push(kg_req_issue("cors-origin-bypass", "CORS: origin matched by suffix", sev_of(rs), "firm", rs,
            "Origin: " + suffix + " → Access-Control-Allow-Origin: " + suffix,
            "The server accepts origins that end with its own host name, so an attacker only needs a domain like " + authority + "." + t + ".example.",
            "942", remediation));
        return found;
    }
    let prefix = scheme + "://" + t + authority;
    let rp = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + prefix]});
    if kg_header(rp, "access-control-allow-origin") == prefix {
        found.push(kg_req_issue("cors-origin-bypass", "CORS: origin matched by prefix", sev_of(rp), "firm", rp,
            "Origin: " + prefix + " → Access-Control-Allow-Origin: " + prefix,
            "The server accepts origins that start with its own host name, so an attacker only needs a domain like " + t + authority + ".",
            "942", remediation));
        return found;
    }
    if scheme == "https" {
        let plain = "http://" + authority;
        let rh = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + plain]});
        if cred_of(rh) && kg_header(rh, "access-control-allow-origin") == plain {
            found.push(kg_req_issue("cors-http-origin", "CORS: plain-HTTP origin trusted with credentials", "low", "firm", rh,
                "Origin: " + plain + " → Access-Control-Allow-Origin: " + plain + " (credentials)",
                "The HTTPS site accepts its plain-HTTP origin with credentials, so anyone on the network path can read authenticated responses.",
                "942", remediation));
        }
    }
    found
}
