// GET accepted where the form posts (CWE-16): the state-changing endpoint answers a GET built
// from the form's own pairs.

fn check(ex) {
    let found = [];
    if ex.method != "POST" {
        return found;
    }
    if !kg_req_header(ex, "content-type").to_lower().contains("application/x-www-form-urlencoded") {
        return found;
    }
    let body = history.request(ex.id).body;
    if body == "" {
        return found;
    }
    let base = scan.probe(ex.id);
    // An error page matches an error page: only a POST that works proves anything.
    if base.status >= 400 {
        return found;
    }
    let r = scan.probe(ex.id, "", "", #{method: "GET", path: kg_add_query(kg_target(ex), body), body: "", del_header: ["Content-Type"]});
    if r.status == base.status && kg_similar(base, r) >= 0.95 {
        found.push(kg_req_issue("get-for-post", "State-changing request accepted over GET", "info", "firm", r,
            "GET " + kg_add_query(kg_target(ex), body) + " → " + r.status + ", same response as the POST",
            "The endpoint performs the same action for a GET with the form's values in the query, so it can be triggered by an image tag, a link preview or a prefetcher.",
            "16", "Accept only the documented method for state changes (answer 405 for GET), and keep action tokens in the body."));
    }
    found
}
