// Host header injection and spoofable client IP (CWE-20 via request headers): the server builds
// URLs or trusts the caller's address from headers it should not honour.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    let t = kg_token();
    let evil = t + ".example";
    let where_re = "Host header injection";

    let r1 = kg_probe_scoped(ex.id, "", "", #{set_header: ["Host: " + evil]});
    let shown1 = if r1 == () { "" } else if r1.body.contains(evil) { r1.body } else { kg_header(r1, "location") };
    if r1 != () && r1.status < 400 && shown1.contains(evil) {
        found.push(kg_req_issue("host-header-injection", where_re, "medium", "firm", r1,
            "Host: " + evil + " → " + kg_around(shown1, evil),
            "The Host header sent by the client ends up in the response, so password-reset links and cache entries can point at an attacker's host.",
            "20", "Build absolute URLs from configuration, not from the Host header, and allow only known host names."));
    }
    let r2 = scan.probe(ex.id, "", "", #{set_header: ["X-Forwarded-Host: " + evil]});
    let shown2 = if r2.body.contains(evil) { r2.body } else { kg_header(r2, "location") };
    if r2.status < 400 && shown2.contains(evil) {
        found.push(kg_req_issue("host-header-injection", "Host header injection (X-Forwarded-Host)", "medium", "firm", r2,
            "X-Forwarded-Host: " + evil + " → " + kg_around(shown2, evil),
            "A forwarded-host header from the client ends up in the response, so links and cache entries can point at an attacker's host.",
            "20", "Ignore X-Forwarded-Host unless a trusted proxy sets it, and build URLs from configuration."));
    }
    let ip = "198.51.100." + kg_rand(2, 250);
    let r3 = scan.probe(ex.id, "", "", #{set_header: ["X-Forwarded-For: " + ip]});
    if r3.body.contains(ip) && !base.body.contains(ip) {
        found.push(kg_req_issue("client-ip-spoofable", "Spoofable client IP address", "info", "firm", r3,
            "X-Forwarded-For: " + ip + " → " + kg_around(r3.body, ip),
            "The page shows the client address taken from X-Forwarded-For, so rate limits, audit logs and IP allow-lists can be bypassed.",
            "348", "Trust forwarding headers only from known proxies (and overwrite them there); use the socket address otherwise."));
    }
    kg_blind(ex.id, "", "", #{set_header: ["Host: {{oast:ssrf-host}}"]});
    found
}
