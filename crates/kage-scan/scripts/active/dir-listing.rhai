// Directory listing (CWE-548): a directory of the site answers with an index of its files.

fn listing(body) {
    "(?i)<title>\\s*Index of /|<h1>\\s*Index of /|\\[To Parent Directory\\]|<title>\\s*Directory listing for /|Directory Listing For \\[?/|<h2>\\s*Directory listing of /"
}

// The directories `/a/`, `/a/b/` above `path` (the file itself excluded).
fn parents(path) {
    let dirs = ["/"];
    let segs = path.split("/");
    let acc = "";
    let last = segs.len() - 1;
    for i in 0..segs.len() {
        if i >= last || segs[i] == "" {
            continue;
        }
        acc += "/" + segs[i];
        dirs.push(acc + "/");
    }
    dirs
}

fn check(ex) {
    let found = [];
    let origin = kg_origin(ex);
    let dirs = parents(kg_path(ex));
    for r in history.ls(#{host: ex.host, exclude_probes: true, limit: 200}).items {
        let u = r.url ?? "";
        if u == "" || !kg_under(origin, u) {
            continue;
        }
        let rest = u.sub_string(origin.len()).split("#")[0].split("?")[0];
        for d in parents(rest) {
            if !dirs.contains(d) {
                dirs.push(d);
            }
        }
    }
    if dirs.len() > kg_scale(15) {
        dirs.truncate(kg_scale(15));
    }
    for d in dirs {
        let r = kg_get(ex, d);
        if r.status != 200 || !regex_is_match(listing(r.body), r.body) {
            continue;
        }
        let m = regex_find(listing(r.body), r.body);
        found.push(kg_url_issue("directory-listing", "Directory listing enabled", "low", "firm", r,
            d + " → " + kg_around(r.body, m),
            "The directory answers with an index of its files, so every name in it (including deleted or temporary files) can be found and downloaded.",
            "548", "Disable directory indexes (Options -Indexes, autoindex off) and keep non-public files out of the web root."));
    }
    found
}
