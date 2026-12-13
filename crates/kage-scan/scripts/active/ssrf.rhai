// Server-side request forgery (CWE-918): URL-like values (every value at high strength) pointed
// at {{oast:ssrf-oob}} (filed when the out-of-band hit arrives) and at the cloud metadata service.

fn check(ex) {
    let found = [];
    let names = ["url", "uri", "link", "src", "source", "dest", "target", "callback", "webhook", "feed", "host", "domain", "site", "image", "img", "avatar", "endpoint", "proxy", "fetch", "load", "path", "file", "document", "pdf"];
    let marker = "(ami-id|instance-id|iam/|computeMetadata|metadata/v1)";
    if regex_is_match(marker, scan.probe(ex.id).body) {
        return found;
    }
    let every = kg_strength() == "high";
    for p in kg_points(ex, 40) {
        let n = p.name.to_lower();
        if !(every || names.contains(n) || p.value.starts_with("http") || regex_is_match("^[a-z0-9.-]+\\.[a-z]{2,}(/|$)", p.value)) {
            continue;
        }
        kg_blind(ex.id, p.id, "http://{{oast:ssrf-oob}}/", #{});
        if kg_strength() != "low" {
            kg_blind(ex.id, p.id, "https://{{oast:ssrf-oob}}/", #{});
        }
        let plain = "http://169.254.169.254/latest/meta-data/";
        let q = plain;
        let r = scan.probe(ex.id, p.id, q);
        let m = regex_find(marker, r.body);
        if m == () {
            // Other providers' endpoints and encodings of the address from the cheat sheet.
            for alt in kg_url_bypass("cloud-metadata-endpoints", #{}, 15) {
                if alt == plain {
                    continue;
                }
                r = scan.probe(ex.id, p.id, alt);
                m = regex_find(marker, r.body);
                if m != () {
                    q = alt;
                    break;
                }
            }
        }
        if m != () {
            found.push(kg_issue("ssrf-metadata", "Server-side request forgery (cloud metadata reachable)", "critical", "certain", p, r,
                if q == plain { kg_around(r.body, m) } else { "payload " + q + " → " + kg_around(r.body, m) },
                "The server fetched the URL in the value and returned the cloud metadata service's answer.",
                "918", "Fetch only allow-listed hosts; resolve and block private, loopback and link-local addresses; require IMDSv2."));
        }
    }
    found
}
