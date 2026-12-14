// Web cache deception (CWE-525): a static-looking suffix on a private page is cached and then
// served to a request without credentials.

fn check(ex) {
    let found = [];
    if ex.method != "GET" {
        return found;
    }
    let base = scan.probe(ex.id);
    if base.status < 200 || base.status >= 300 || !(kg_html(base) || kg_header(base, "content-type").to_lower().contains("json")) {
        return found;
    }
    if kg_req_header(ex, "cookie") == "" && kg_req_header(ex, "authorization") == "" {
        return found;
    }
    // The page must be personal: without credentials it answers the same if it is public.
    let anon = scan.probe(ex.id, "", "", #{del_header: ["Cookie", "Authorization"]});
    if kg_similar(base, anon) >= 0.8 {
        return found;
    }
    let t = kg_token();
    let path = kg_path(ex);
    if path.ends_with("/") {
        path = path.sub_string(0, path.len() - 1);
    }
    let qs = kg_query(ex);
    for suffix in kg_take(["/kg" + t + ".css", ";kg" + t + ".css", "/kg" + t + ".js", "%2Fkg" + t + ".css", "/kg" + t + ".png"]) {
        let target = path + suffix;
        if !target.starts_with("/") {
            target = "/" + target;
        }
        // The page the query selects is the private one.
        if qs != "" {
            target += "?" + qs;
        }
        let a = scan.probe(ex.id, "", "", #{path: target});
        if a.status >= 300 || kg_similar(base, a) < 0.8 {
            continue;
        }
        let b = scan.probe(ex.id, "", "", #{path: target, del_header: ["Cookie", "Authorization"]});
        if kg_similar(a, b) >= 0.8 {
            found.push(kg_req_issue("cache-deception", "Web cache deception", "high", "firm", b,
                target + " returned the private page to a request without credentials",
                "A private page is still served when a static suffix is appended and its credentials are dropped, so a cache (or any user) can store and read it as if it were public.",
                "525", "Cache only by explicit rule, never by file extension; answer 404 for unknown suffixes and send Cache-Control: no-store on private pages."));
            break;
        }
    }
    found
}
