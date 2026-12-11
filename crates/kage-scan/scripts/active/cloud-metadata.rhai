// Cloud metadata through the Host header (CWE-918): the proxy routes the request to the
// instance metadata service, whose answer proves the redirect.

fn entries() {
    [
        ["AWS", "169.254.169.254", "/latest/meta-data/", [], "ami-id|instance-id|local-hostname"],
        ["GCP", "metadata.google.internal", "/computeMetadata/v1/", ["Metadata-Flavor: Google"], "(?m)^(?:instance|project)/$"],
        ["Azure", "169.254.169.254", "/metadata/instance?api-version=2021-02-01", ["Metadata: true"], "\"compute\"[\\s\\S]*\"network\""],
        ["Alibaba", "100.100.100.200", "/latest/meta-data/", [], "image-id|region-id"],
        ["Oracle", "169.254.169.254", "/opc/v2/instance/", ["Authorization: Bearer Oracle"], "\"availabilityDomain\""]
    ]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    for e in entries() {
        if regex_is_match(e[4], base.body) {
            // The page already shows this metadata: the request never had to reach it.
            continue;
        }
        let set = ["Host: " + e[1]];
        for h in e[3] {
            set.push(h);
        }
        let r = kg_probe_scoped(ex.id, "", "", #{method: "GET", path: e[2], body: "", del_header: ["Content-Type"], set_header: set});
        if r == () || r.status < 200 || r.status >= 300 || !regex_is_match(e[4], r.body) {
            continue;
        }
        let m = regex_find(e[4], r.body);
        found.push(kg_req_issue("cloud-metadata", "Cloud metadata reachable through the Host header (" + e[0] + ")", "critical", "firm", r,
            "Host: " + e[1] + e[2] + " → " + kg_around(r.body, m),
            "Replacing the Host header made the server fetch the " + e[0] + " instance metadata service, so SSRF through the Host header yields the instance's credentials.",
            "918", "Route only known Host values to the application, and require IMDSv2 (or block 169.254.169.254) for the instance."));
    }
    found
}
