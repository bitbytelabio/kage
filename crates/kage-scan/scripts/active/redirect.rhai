// Open redirect (CWE-601): a redirect to an attacker host chosen by a parameter.

fn check(ex) {
    let found = [];
    let names = ["url", "uri", "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to", "returnurl", "next", "continue", "dest", "destination", "goto", "target", "r", "u", "forward", "callback", "to", "found", "view", "login_url", "logout"];
    for p in kg_points(ex, 40) {
        let n = p.name.to_lower();
        if !(names.contains(n) || p.value.starts_with("http") || p.value.starts_with("/")) {
            continue;
        }
        for q in kg_take(["https://kage-redirect.example/", "//kage-redirect.example/", "https:kage-redirect.example", "/\\kage-redirect.example"]) {
            let r = scan.probe(ex.id, p.id, q);
            let loc = kg_header(r, "location");
            let meta = regex_find("(?i)(http-equiv=.refresh[^>]*url=|location(\\.href)?\\s*=\\s*['\"])[^'\"]*kage-redirect\\.example", r.body);
            if (r.status >= 300 && r.status < 400 && regex_is_match("^(https?:[/\\\\]*|[/\\\\]{2}|/\\\\)kage-redirect\\.example", loc)) || meta != () {
                found.push(kg_issue("open-redirect", "Open redirect", "medium", "firm", p, r,
                    "payload " + q + " → " + r.status + " Location: " + loc,
                    "The value chooses where the user is redirected, so links on this site can send victims to any host.",
                    "601", "Redirect only to relative paths or an allow-list of hosts; reject scheme-relative and backslash forms."));
                break;
            }
        }
    }
    found
}
