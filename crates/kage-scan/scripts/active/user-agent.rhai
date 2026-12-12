// User agent-dependent response (CWE-16 via the User-Agent header): the page answers differently
// to a crawler or an old browser, which hides content from users or serves them weaker pages.

fn agents() {
    [
        ["Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"],
        ["iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4"],
        ["IE6", "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"],
        ["curl", "curl/8.0.1"],
        ["msnbot", "msnbot/1.1 (+http://search.msn.com/msnbot.htm)"],
        ["Firefox", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0"],
        ["Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"],
        ["Yahoo", "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)"]
    ]
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if !(kg_html(base) || kg_header(base, "content-type").to_lower().contains("json")) {
        return found;
    }
    // The page must answer the same way twice, or every difference below means nothing.
    if kg_similar(base, scan.probe(ex.id)) < 0.98 {
        return found;
    }
    let different = [];
    let first = ();
    for a in kg_take(agents()) {
        let r = scan.probe(ex.id, "", "", #{set_header: ["User-Agent: " + a[1]]});
        if r.status != base.status || kg_similar(base, r) < 0.9 {
            different.push(a[0]);
            if type_of(first) != "map" {
                first = r;
            }
        }
    }
    if different.len() > 0 {
        found.push(kg_req_issue("user-agent-dependent", "User agent-dependent response", "info", "firm", first,
            "different for " + kg_join(different, ", "),
            "The response depends on the User-Agent header: content shown to one agent is hidden from another, which hides pages from users or serves crawlers data users cannot see.",
            "16", "Serve the same content to every client; use responsive design instead of agent sniffing, and never gate data on the User-Agent."));
    }
    found
}
