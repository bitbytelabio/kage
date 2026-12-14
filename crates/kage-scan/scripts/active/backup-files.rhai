// Backup and editor files (CWE-530): a sibling of the script exists with a backup suffix and
// holds source or the same page.

fn marker() {
    "<\\?php|<%@|<%=|^#!/|import java\\.|using System;|require\\(['\"]"
}

fn check(ex) {
    let found = [];
    if ex.method != "GET" {
        return found;
    }
    let base = scan.probe(ex.id);
    if base.status >= 400 {
        return found;
    }
    let path = kg_path(ex);
    let fname = regex_find("[^/]+$", path);
    if fname == () || !regex_is_match("^[^./]+\\.[A-Za-z0-9]{1,5}$", fname) {
        return found;
    }
    let dot = fname.index_of(".");
    let stem = fname.sub_string(0, dot);
    let ext = fname.sub_string(dot + 1);
    let dir = path.sub_string(0, path.len() - fname.len());
    let t = kg_token();
    let ctrl = kg_get(ex, dir + "kg" + t + "." + ext);
    let ctrl_same = ctrl.status >= 200 && ctrl.status < 300;
    let candidates = [
        fname + ".bak", fname + "~", fname + ".old", "." + fname + ".swp", fname + ".orig", fname + ".save",
        stem + ".bak", fname + ".backup", fname + ".tmp", fname + ".1", "Copy%20of%20" + fname, fname + ".txt",
        fname + ".zip", stem + ".old"
    ];
    for c in kg_take(candidates) {
        let r = kg_get(ex, dir + c);
        if r.status < 200 || r.status >= 300 || r.len == 0 {
            continue;
        }
        if ctrl_same && kg_similar(ctrl, r) >= 0.8 {
            continue;
        }
        let m = regex_find(marker(), r.body);
        let firm = m != ();
        if !firm && kg_similar(base, r) >= 0.9 {
            continue;
        }
        found.push(kg_url_issue("backup-file", "Backup file exposed: " + dir + c, "medium", if firm { "firm" } else { "tentative" }, r,
            dir + c + " → " + r.status + (if firm { ": " + kg_around(r.body, m) } else { "" }),
            "A sibling of the requested file exists with a backup or editor suffix" + (if firm { " and holds source code" } else { "" }) + ", so a copy of the application (often with credentials) can be downloaded.",
            "530", "Remove backup and editor files from the web root, deny the suffixes for dot-files and ~ files, and deploy from a build artifact."));
        break;
    }
    found
}
