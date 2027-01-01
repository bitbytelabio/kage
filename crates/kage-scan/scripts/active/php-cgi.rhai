// PHP-CGI (CVE-2012-1823, CVE-2024-4577; CWE-540, CWE-94): the -s source view and the -d
// argument injection of the CGI SAPI.

fn source_marker() {
    "<code><span style=\"color: #[0-9A-Fa-f]{6}\">|&lt;\\?php"
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    let path = kg_path(ex);
    if !(regex_is_match("(?i)\\.php$", path) || kg_header(base, "x-powered-by").to_lower().contains("php")) {
        return found;
    }
    let s = kg_get(ex, path + "?-s");
    if s.status == 200 && regex_is_match(source_marker(), s.body) && !regex_is_match(source_marker(), base.body) {
        found.push(kg_req_issue("php-cgi-source", "PHP-CGI source disclosure (CVE-2012-1823)", "high", "firm", s,
            path + "?-s → " + kg_around(s.body, "php"),
            "The CGI SAPI treated -s as an option and printed the script's highlighted source instead of running it.",
            "540", "Run PHP through php-fpm (not the CGI binary), and keep the binary out of reach of the web server's URL mapping."));
    }
    for q in kg_take(["?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input", "?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input"]) {
        let t = kg_token();
        let a = kg_rand(1000, 9999);
        let b = kg_rand(1000, 9999);
        let answer = t + ("" + (a * b));
        let code = "<?php echo \"" + t + "\" . (" + a + "*" + b + "); die(); ?>";
        let r = scan.probe(ex.id, "", "", #{method: "POST", path: path + q, body: code, content_type: "application/x-www-form-urlencoded"});
        if r.body.contains(answer) && !base.body.contains(answer) {
            found.push(kg_req_issue("php-cgi-rce", "PHP-CGI argument injection (CVE-2024-4577)", "critical", "firm", r,
                path + q + " → " + kg_around(r.body, answer),
                "Query-string options were passed to the PHP CGI binary, which prepended the request body as PHP code and ran it.",
                "94", "Run PHP through php-fpm, or upgrade PHP (8.3.8, 8.2.20, 8.1.29) and disable cgi.force_redirect; never let the CGI binary parse the query string."));
            break;
        }
    }
    found
}
