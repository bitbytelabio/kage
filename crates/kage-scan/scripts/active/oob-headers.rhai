// External service interaction from request headers (CWE-918), HTTPoxy included: a header the
// server turns into a fetch or a proxy makes the target contact the probes' hosts.

fn check(ex) {
    kg_blind(ex.id, "", "", #{set_header: [
        "Referer: http://{{oast:ssrf-header.referer}}/",
        "X-Forwarded-For: {{oast:ssrf-header.x-forwarded-for}}",
        "True-Client-IP: {{oast:ssrf-header.true-client-ip}}",
        "X-Real-IP: {{oast:ssrf-header.x-real-ip}}",
        "X-Forwarded-Host: {{oast:ssrf-header.x-forwarded-host}}",
        "From: root@{{oast:ssrf-header.from}}",
        "Contact: root@{{oast:ssrf-header.contact}}",
        "X-Wap-Profile: http://{{oast:ssrf-header.x-wap-profile}}/wap.xml",
        "Proxy: http://{{oast:httpoxy}}/"
    ]});
    []
}
