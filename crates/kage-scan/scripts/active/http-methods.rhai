// HTTP methods (CWE-693, CWE-749): TRACE echoes the request (cross-site tracing), and OPTIONS
// advertises write or WebDAV methods the page does not need.

fn check(ex) {
    let found = [];
    let t = kg_token();
    let hname = "X-" + kg_token();
    for m in ["TRACE", "TRACK"] {
        let r = scan.probe(ex.id, "", "", #{method: m, path: "/", body: "", del_header: ["Content-Type"], set_header: [hname + ": " + t]});
        if r.status == 200 && r.body.contains(t) {
            found.push(kg_req_issue("trace-enabled", "TRACE method enabled", "low", "certain", r,
                r.status + " and the " + hname + " header echoed in the body",
                "The server answers TRACE by echoing the request, which older browsers let script read through XST.",
                "693", "Disable TRACE and TRACK (TraceEnable off in Apache, allowMethods without TRACE)."));
            break;
        }
    }
    let risky = ["PUT", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "CONNECT"];
    let paths = ["/"];
    let here = kg_path(ex);
    if here != "/" {
        paths.push(here);
    }
    for p in paths {
        let r = scan.probe(ex.id, "", "", #{method: "OPTIONS", path: p, body: "", del_header: ["Content-Type"]});
        let allow = kg_header(r, "allow") + "," + kg_header(r, "public");
        let bad = [];
        for m in risky {
            if regex_is_match("(?i)(?:^|[,\\s])" + m + "(?:$|[,\\s])", allow) {
                bad.push(m);
            }
        }
        if bad.len() > 0 {
            found.push(kg_req_issue("risky-methods", "Risky HTTP methods advertised", "info", "firm", r,
                p + " Allow: " + kg_header(r, "allow"),
                "OPTIONS lists " + kg_join(bad, ", ") + ", which let a client write, delete or mount resources the page does not offer.",
                "749", "Answer OPTIONS with only the methods the endpoint implements, and disable WebDAV and write methods at the server."));
            break;
        }
    }
    found
}
