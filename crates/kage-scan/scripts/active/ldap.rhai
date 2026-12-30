// LDAP injection (CWE-90): filter syntax in the value makes an LDAP search fail, or the
// server treats injected filter operators as part of the search.

fn errors() {
    [
        "javax\\.naming\\.", "LDAPException", "com\\.sun\\.jndi\\.ldap", "(?i)Bad search filter",
        "(?i)Invalid DN syntax", "(?i)search filter is invalid", "(?i)Invalid search filter",
        "(?i)ldap_search(?:_ext)?\\(\\)", "(?i)supplied argument is not a valid ldap", "IPWorksASP\\.LDAP",
        "Module Products\\.LDAPMultiPlugins", "System\\.DirectoryServices", "Novell\\.Directory\\.Ldap",
        "org\\.apache\\.directory\\.api\\.ldap", "(?i)Protocol error occurred",
        "(?i)An inappropriate matching occurred", "(?i)A constraint violation occurred", "0x80005000",
        "(?i)unbalanced parenthes"
    ]
}

fn ldap_error(body) {
    for re in errors() {
        let m = regex_find(re, body);
        if m != () {
            return m;
        }
    }
    ""
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status >= 400 {
        return found;
    }
    // A second untouched replay says the endpoint answers the same way twice.
    let base2 = scan.probe(ex.id);
    let steady = kg_similar(base, base2) >= 0.95;
    for p in kg_points(ex, 30) {
        if p.kind == "path" {
            continue;
        }
        let attack = scan.probe(ex.id, p.id, "|!<>=~=>=<=*(),+-\"'\\/");
        let placebo = scan.probe(ex.id, p.id, kg_token() + kg_token());
        let m = ldap_error(attack.body);
        if m != "" && ldap_error(base.body) == "" && ldap_error(placebo.body) == "" {
            found.push(kg_issue("ldap-injection", "LDAP injection (error-based)", "high", "firm", p, attack,
                "payload filter syntax → " + kg_around(attack.body, m),
                "LDAP filter syntax in the value broke the server's LDAP search and its error came back.",
                "90", "Escape values interpolated into LDAP filters (RFC 4515) or bind them as parameters."));
            continue;
        }
        if kg_strength() == "low" || p.value == "" || !steady {
            continue;
        }
        let t = kg_token();
        let rnd = scan.probe(ex.id, p.id, t + t);
        let t1 = scan.probe(ex.id, p.id, p.value + ")(objectClass=*");
        let attr = "a" + t;
        let t2 = scan.probe(ex.id, p.id, p.value + ")(" + attr + "=1");
        if kg_similar(base, rnd) < 0.8 && kg_similar(base, t1) >= 0.95 && kg_similar(base, t2) < 0.8 {
            found.push(kg_issue("ldap-injection", "LDAP injection (boolean-based)", "high", "tentative", p, t1,
                "a random value changed the response, closing the filter and adding objectClass=* did not",
                "The response depends on the injected filter syntax: closing the search filter and adding a match made the page answer like the original, so filter operators in the value reach the directory.",
                "90", "Escape values interpolated into LDAP filters (RFC 4515) or bind them as parameters."));
        }
    }
    found
}
