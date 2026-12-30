// Web cache poisoning (CWE-349): a header the origin reflects into the response is not part of
// the cache key, so the poisoned response is served to plain requests.

fn check(ex) {
    let found = [];
    if ex.method != "GET" {
        return found;
    }
    let base = scan.probe(ex.id);
    if base.status >= 400 {
        return found;
    }
    let t = kg_token();
    let host = t + "." + kg_token() + ".com";
    let probes = [
        ["X-Forwarded-Host", host],
        ["X-Host", host],
        ["X-Forwarded-Server", host],
        ["X-HTTP-Host-Override", host],
        ["Forwarded", "host=" + host],
        ["X-Forwarded-Scheme", "http"],
        ["X-Forwarded-Proto", "http"]
    ];
    for h in kg_take(probes) {
        let name = h[0];
        let value = h[1];
        let host_header = value.contains(host);
        let bname = kg_token();
        let buster = bname + "=" + kg_token();
        let path = kg_add_query(kg_target(ex), buster);
        let r1 = scan.probe(ex.id, "", "", #{path: path, set_header: [name + ": " + value]});
        let effect = if host_header {
            r1.body.contains(host) || kg_header(r1, "location").contains(host)
        } else {
            r1.status >= 300 && r1.status < 400 && !(base.status >= 300 && base.status < 400)
        };
        if !effect {
            continue;
        }
        let r2 = scan.probe(ex.id, "", "", #{path: path});
        let cached = if host_header {
            r2.body.contains(host) || kg_header(r2, "location").contains(host)
        } else {
            r2.status >= 300 && r2.status < 400 && !(base.status >= 300 && base.status < 400)
        };
        if cached {
            found.push(kg_req_issue("cache-poisoning", "Web cache poisoning", "high", "certain", r2,
                name + ": " + value + " answered to a plain request (" + buster + "): " + kg_around(r2.body, host),
                "A response changed by the " + name + " request header was served again to a request without it, so one attacker request poisons the cache for everyone.",
                "349", "Add the header to the cache key, or stop reflecting it; cache only responses that do not depend on unkeyed input."));
            break;
        }
    }
    found
}
