// Forbidden page bypass (CWE-285): path or header tricks make a 401/403 page answer like a
// normal page.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if base.status != 401 && base.status != 403 {
        return found;
    }
    let path = kg_path(ex);
    if path == "/" || path == "" {
        return found;
    }
    let q = kg_query(ex);
    let qs = if q == "" { "" } else { "?" + q };
    let t = kg_token();
    let ctrl = kg_get(ex, "/kg" + t);
    let ctrl_ok = ctrl.status >= 200 && ctrl.status < 300;
    let variants = [
        "/%2e" + path, path + "/.", path + "/./", "/" + path, path + "%20", path + "%09",
        path + "..;/", path + ";/", path + "?", path + "/", path.to_upper()
    ];
    for v in kg_take(variants) {
        let r = scan.probe(ex.id, "", "", #{path: v + qs});
        if r.status < 200 || r.status >= 300 || r.len == 0 {
            continue;
        }
        if ctrl_ok && kg_similar(ctrl, r) >= 0.9 {
            continue;
        }
        found.push(kg_req_issue("forbidden-bypass", "Access control bypass by path obfuscation", "medium", "firm", r,
            v + qs + " → " + r.status + " (" + r.len + " bytes), the plain path → " + base.status,
            "A differently written path returned the page the server forbids, so authorization is decided on the raw path instead of the normalised one.",
            "285", "Authorize on the canonical, normalised path (and the same decoding the app uses), and reject ambiguous forms instead of guessing."));
        return found;
    }
    let proxy = [["X-Original-URL", path], ["X-Rewrite-URL", path]];
    // The header probes ask for `/`: a site whose `/` answers on its own proves nothing.
    let root = scan.probe(ex.id, "", "", #{path: "/"});
    let root_ok = root.status >= 200 && root.status < 300;
    for h in proxy {
        let r = scan.probe(ex.id, "", "", #{path: "/", set_header: [h[0] + ": " + h[1]]});
        if r.status < 200 || r.status >= 300 || r.len == 0 {
            continue;
        }
        if ctrl_ok && kg_similar(ctrl, r) >= 0.9 {
            continue;
        }
        if root_ok && kg_similar(root, r) >= 0.9 {
            continue;
        }
        found.push(kg_req_issue("forbidden-bypass", "Access control bypass by URL header", "medium", "firm", r,
            h[0] + ": " + h[1] + " → " + r.status + ", the plain path → " + base.status,
            "A request header chose the path the server served, so front-end rules on the request target do not protect the endpoint.",
            "285", "Ignore URL-override headers at the application layer, and enforce authorization inside the application."));
        return found;
    }
    let ips = ["X-Forwarded-For", "X-Real-IP", "X-Custom-IP-Authorization", "X-Originating-IP", "X-Remote-IP", "X-Client-IP", "True-Client-IP"];
    for name in kg_take(ips) {
        let r = scan.probe(ex.id, "", "", #{set_header: [name + ": 127.0.0.1"]});
        if r.status < 200 || r.status >= 300 || r.len == 0 {
            continue;
        }
        if ctrl_ok && kg_similar(ctrl, r) >= 0.9 {
            continue;
        }
        found.push(kg_req_issue("forbidden-bypass", "Access control bypass by spoofed client IP", "medium", "firm", r,
            name + ": 127.0.0.1 → " + r.status + ", the plain request → " + base.status,
            "The server trusts a client-controlled address header for authorization, so the forbidding rule can be skipped.",
            "285", "Authorize the authenticated identity, not the client address; trust forwarding headers only from known proxies."));
        return found;
    }
    let fwd = scan.probe(ex.id, "", "", #{set_header: ["Forwarded: for=127.0.0.1"]});
    if fwd.status >= 200 && fwd.status < 300 && fwd.len > 0 && !(ctrl_ok && kg_similar(ctrl, fwd) >= 0.9) {
        found.push(kg_req_issue("forbidden-bypass", "Access control bypass by spoofed Forwarded address", "medium", "firm", fwd,
            "Forwarded: for=127.0.0.1 → " + fwd.status + ", the plain request → " + base.status,
            "The server trusts the Forwarded header for authorization, so the forbidding rule can be skipped.",
            "285", "Authorize the authenticated identity, not the client address; trust forwarding headers only from known proxies."));
    }
    found
}
