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
        // With credentials nothing worse remains; without, the null origin may still be
        // trusted with them.
        if cred_of(r) {
            return found;
        }
    }
    let rn = scan.probe(ex.id, "", "", #{set_header: ["Origin: null"]});
    if kg_header(rn, "access-control-allow-origin") == "null" {
        found.push(kg_req_issue("cors-null-origin", "CORS: null origin trusted", sev_of(rn), "firm", rn,
            "Origin: null → Access-Control-Allow-Origin: null" + (if cred_of(rn) { " (credentials)" } else { "" }),
            "A sandboxed iframe or data: page sends Origin: null, so accepting it exposes the response to any attacker page.",
            "942", remediation));
        if cred_of(rn) {
            return found;
        }
    }
    let host = authority;
    let port_part = "";
    if authority.starts_with("[") {
        let close = authority.index_of("]");
        if close > 0 {
            host = authority.sub_string(0, close + 1);
            port_part = authority.sub_string(close + 1);
        }
    } else {
        let colon = authority.index_of(":");
        if colon >= 0 {
            host = authority.sub_string(0, colon);
            port_part = authority.sub_string(colon);
        }
    }
    let is_ip = host.starts_with("[") || regex_is_match("^[0-9.]+$", host);
    let bypassed = false;
    if !is_ip {
        let prefix = scheme + "://" + host + "." + t + ".example" + port_part;
        let rp = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + prefix]});
        if kg_header(rp, "access-control-allow-origin") == prefix {
            bypassed = true;
            found.push(kg_req_issue("cors-origin-bypass", "CORS: origin matched by prefix", sev_of(rp), "firm", rp,
                "Origin: " + prefix + " → Access-Control-Allow-Origin: " + prefix + (if cred_of(rp) { " (credentials)" } else { "" }),
                "The server accepts origins that start with its own host name, so an attacker only needs a domain like " + host + "." + t + ".example.",
                "942", remediation));
            if cred_of(rp) {
                return found;
            }
        }
        let suffix = scheme + "://" + t + host + port_part;
        let rs = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + suffix]});
        if kg_header(rs, "access-control-allow-origin") == suffix {
            bypassed = true;
            found.push(kg_req_issue("cors-origin-bypass", "CORS: origin matched by suffix", sev_of(rs), "firm", rs,
                "Origin: " + suffix + " → Access-Control-Allow-Origin: " + suffix + (if cred_of(rs) { " (credentials)" } else { "" }),
                "The server accepts origins that end with its own host name, so an attacker only needs a domain like " + t + host + ".",
                "942", remediation));
            if cred_of(rs) {
                return found;
            }
        }
    }
    // Cheat-sheet origins (medium and high strength) that parsers disagree on; skipped when
    // the server reflects any origin (already reported) or a bypass was found above.
    if acao != sent && !bypassed {
        for o in kg_url_bypass("all", #{tag: "CORS", attacker: t + ".example", allowed: host, scheme: scheme + "://"}, 15) {
            // An Origin has no path: `http://s<allowed>/` is sent as `http://s<allowed>`.
            let base = if o.ends_with("/") { o.sub_string(0, o.len() - 1) } else { o };
            let sent_o = base + port_part;
            // `null` was probed above; loopback entries can equal the target's own origin.
            if o == "null" || sent_o == scheme + "://" + authority {
                continue;
            }
            let ro = scan.probe(ex.id, "", "", #{set_header: ["Origin: " + sent_o]});
            if kg_header(ro, "access-control-allow-origin") == sent_o {
                found.push(kg_req_issue("cors-origin-bypass", "CORS: origin allow-list bypassed", sev_of(ro), "firm", ro,
                    "Origin: " + sent_o + " → Access-Control-Allow-Origin: " + sent_o + (if cred_of(ro) { " (credentials)" } else { "" }),
                    "The server trusts an origin that only resembles its own host name, so an attacker who controls " + sent_o + " reads its responses.",
                    "942", remediation));
                if cred_of(ro) {
                    return found;
                }
                break;
            }
        }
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
