// Padding oracle (CWE-209 via CBC padding): flipping the last byte of an encrypted-looking
// value changes how the server fails, which lets an attacker decrypt and forge ciphertexts.

fn padding_error() {
    "(?i)BadPaddingException|padding is invalid|invalid padding|bad padding|padding error|PaddingException|CryptographicException|decrypt(?:ion)? (?:error|failed)"
}

fn scheme_of(v) {
    if regex_is_match("^(?:[0-9a-fA-F]{2}){16,}$", v) {
        return "hex";
    }
    if regex_is_match("^[A-Za-z0-9_-]{22,}={0,2}$", v) && (v.contains("-") || v.contains("_")) {
        return "base64url";
    }
    if regex_is_match("^[A-Za-z0-9+/]{20,}={0,2}$", v) && v.len() % 4 == 0 {
        return "base64";
    }
    ""
}

fn encode(scheme, b) {
    if scheme == "hex" { hex_encode(b) } else if scheme == "base64url" { base64url_encode(b) } else { base64_encode(b) }
}

fn decode(scheme, v) {
    if scheme == "hex" { hex_decode(v) } else if scheme == "base64url" { base64url_decode(v) } else { base64_decode(v) }
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status != 200 {
        return found;
    }
    let perr = padding_error();
    if regex_is_match(perr, base.body) {
        return found;
    }
    for p in kg_points(ex, 30) {
        let v = p.value;
        if v.len() < 16 || regex_is_match("^[0-9]+$", v) {
            continue;
        }
        let scheme = scheme_of(v);
        if scheme == "" {
            continue;
        }
        let ok = true;
        let b = ();
        try {
            b = decode(scheme, v);
        } catch (e) {
            ok = false;
        }
        if !ok || b.len() < 16 || b.len() % 8 != 0 {
            continue;
        }
        let printable = 0;
        for i in 0..b.len() {
            if b[i] >= 32 && b[i] <= 126 {
                printable += 1;
            }
        }
        // Text-like values are not ciphertexts: it must be mostly non-printable bytes.
        if printable * 4 >= b.len() * 3 {
            continue;
        }
        b[b.len() - 1] = b[b.len() - 1] ^ 1;
        let flipped = encode(scheme, b);
        let v2 = flipped;
        if !v.ends_with("=") {
            v2 = regex_replace_all("=+$", flipped, "");
        }
        let r = scan.probe(ex.id, p.id, v2);
        if regex_is_match(perr, r.body) {
            let e = scan.probe(ex.id, p.id, "");
            if !regex_is_match(perr, e.body) {
                found.push(kg_issue("padding-oracle", "Padding oracle", "high", "firm", p, r,
                    "flipping the last byte → " + kg_around(r.body, regex_find(perr, r.body)),
                    "One flipped bit in the last ciphertext block made the server report a padding error while an empty value did not, so padding validity (and with it plaintext) leaks bit by bit.",
                    "209", "Use authenticated encryption (AES-GCM, ChaCha20-Poly1305) or encrypt-then-MAC, and answer every decryption failure the same way."));
                continue;
            }
        }
        if r.status == 500 && base.status != 500 {
            let e = scan.probe(ex.id, p.id, "");
            if e.status != 500 {
                found.push(kg_issue("padding-oracle", "Padding oracle (differential error)", "high", "tentative", p, r,
                    "flipping the last byte → " + r.status + ", an empty value → " + e.status,
                    "One flipped bit in the last ciphertext block made the server fail differently from an empty value, which usually means padding-validity leaks through the error.",
                    "209", "Use authenticated encryption (AES-GCM, ChaCha20-Poly1305) or encrypt-then-MAC, and answer every decryption failure the same way."));
            }
        }
    }
    found
}
