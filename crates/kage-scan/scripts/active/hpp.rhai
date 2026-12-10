// HTTP parameter pollution (CWE-235, client side): the page builds links from values without
// encoding, so a value adds a parameter of its own.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if !kg_html(base) {
        return found;
    }
    for p in kg_points(ex, 30) {
        if !["query", "form"].contains(p.kind) || p.id.contains(">") {
            continue;
        }
        let t = kg_token();
        let r = scan.probe(ex.id, p.id, p.value + "&kghpp=" + t);
        let re = "(?i)(?:href|action|src|formaction)\\s*=\\s*[\"']?[^\"'>\\s]*[?&](?:amp;)?kghpp=" + t;
        if regex_is_match(re, r.body) {
            found.push(kg_issue("hpp", "HTTP parameter pollution (client-side)", "low", "firm", p, r,
                kg_around(r.body, "kghpp=" + t),
                "The value is written into a link without encoding, so appending &kghpp=… added a parameter of the attacker's choice to the link.",
                "235", "Encode values when building URLs (encodeURIComponent, urlencode) and build query strings with the framework's API."));
        }
    }
    found
}
