// Shellshock (CVE-2014-6271, CWE-78): a function definition in a request header runs when a
// CGI script hands the headers to bash.

fn check(ex) {
    let found = [];
    if !(kg_strength() == "high" || regex_is_match("(?i)\\.(cgi|sh|pl)$|/cgi-bin/", kg_path(ex))) {
        return found;
    }
    let base = scan.probe(ex.id);
    let t = kg_token();
    let a = kg_rand(1000, 9999);
    let b = kg_rand(1000, 9999);
    let answer = t + ("" + (a * b));
    let q = "() { :;}; echo; echo " + t + "$((" + a + "*" + b + "))";
    let r = scan.probe(ex.id, "", "", #{set_header: ["User-Agent: " + q, "Referer: " + q]});
    if r.body.contains(answer) && !base.body.contains(answer) {
        found.push(kg_req_issue("shellshock", "Shellshock (CVE-2014-6271)", "critical", "firm", r,
            "payload " + q + " → " + kg_around(r.body, answer),
            "Bash executed the function definition sent in the User-Agent header and echoed the result, so remote code execution as the web server user follows.",
            "78", "Upgrade bash (4.3 patch 25 or later) and never pass request headers to a shell environment; drop unknown headers at the web server."));
        return found;
    }
    if base.ms > 3000 {
        return found;
    }
    for d in kg_time(["() { :;}; /bin/sleep 5"]) {
        let s = scan.probe(ex.id, "", "", #{set_header: ["User-Agent: " + d, "Referer: " + d]});
        if s.ms >= base.ms + 4500 {
            let again = scan.probe(ex.id, "", "", #{set_header: ["User-Agent: " + d, "Referer: " + d]});
            if again.ms >= base.ms + 4500 {
                found.push(kg_req_issue("shellshock", "Shellshock (CVE-2014-6271), time-based", "critical", "firm", again,
                    "payload " + d + " delayed the response by " + (again.ms - base.ms) + " ms (twice)",
                    "Bash ran the command sent in a request header and slept for five seconds.",
                    "78", "Upgrade bash (4.3 patch 25 or later) and never pass request headers to a shell environment."));
            }
        }
    }
    found
}
