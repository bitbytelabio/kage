// Open redirect (CWE-601): a redirect to an attacker host chosen by a parameter.

fn check(ex) {
    let found = [];
    let names = ["url", "uri", "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to", "returnurl", "next", "continue", "dest", "destination", "goto", "target", "r", "u", "forward", "callback", "to", "found", "view", "login_url", "logout"];
    // Cheat-sheet payloads (medium and high strength) dress the attacker host up as this one,
    // for allow-lists that only check the start, end or presence of the trusted host.
    let attacker = "kage-redirect.example";
    let host = url_host(ex.url, "");
    let extra = kg_url_bypass("domain-allow-list-bypass", #{tag: "URL", attacker: attacker, allowed: host, scheme: "https://"}, 10);
    extra += kg_url_bypass("fake-relative-urls", #{attacker: attacker, allowed: host}, 5);
    for p in kg_points(ex, 40) {
        let n = p.name.to_lower();
        if !(names.contains(n) || p.value.starts_with("http") || p.value.starts_with("/")) {
            continue;
        }
        let own = kg_take(["https://kage-redirect.example/", "//kage-redirect.example/", "https:kage-redirect.example", "/\\kage-redirect.example"]);
        let n_own = own.len();
        for (q, i) in own + extra {
            let r = scan.probe(ex.id, p.id, q);
            let loc = kg_header(r, "location");
            // Where a browser following the Location lands.
            let lands = url_host(ex.url, loc);
            let redirected = r.status >= 300 && r.status < 400 && (lands == attacker || lands.ends_with("." + attacker));
            // The text matches suit only the own payloads, whose host is the attacker's: many
            // cheat-sheet payloads name it but land on the trusted host (`<attacker>@<allowed>`).
            if i < n_own {
                let meta = regex_find("(?i)(http-equiv=.refresh[^>]*url=|location(\\.href)?\\s*=\\s*['\"])[^'\"]*kage-redirect\\.example", r.body);
                redirected = redirected || meta != () || (r.status >= 300 && r.status < 400 && regex_is_match("^(https?:[/\\\\]*|[/\\\\]{2}|/\\\\)kage-redirect\\.example", loc));
            }
            if redirected {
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
