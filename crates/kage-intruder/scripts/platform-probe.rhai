// Identity-platform configuration probe: reads the page and same-origin scripts, extracts
// Auth0/Firebase/Supabase visible configuration and decoded JWT roles, and flags server
// credentials in the client bundle. base_input: optional max-requests=10. Verdict: confirmed
// (server credential exposed), not_shown (visible config only) or open (no provider config).
fn queue_requests(target, wordlists) {
    let lines = atk_lines(target.base_input);
    let req0 = atk_apply_hdrs(target.req, lines);
    let max = parse_int(atk_opt(lines, "max-requests", "10"));
    if max > 10 { max = 10; }
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    let page = atk_send(engine, http_set_request_line(http_remove_header(http_remove_header(req0, "Content-Type"), "Content-Length"), "GET", req_target(req0)), "page");
    if page.status == 0 { return finish(engine, "open", "no response from the endpoint", [], 10); }
    if atk_block(http_body(page.response)) { return finish(engine, "open", "page is a filter block page", [], 10); }
    let origin = target.endpoint;
    let sources = [http_body(page.response)];
    let script_urls = [];
    for m in regex_captures_all("(?i)<script[^>]+src=[\"']([^\"']+)[\"']", http_body(page.response)) {
        let u = `${m[1]}`;
        if u.starts_with("http://") || u.starts_with("https://") {
            if u.starts_with(origin + "/") || u.starts_with(origin + "?") { script_urls.push(u); }
        } else if u.starts_with("/") && !u.starts_with("//") {
            script_urls.push(origin + u);
        }
    }
    let fetched = 0;
    let unsent = [];
    for u in script_urls {
        if !atk_budget(engine, max) { unsent.push(u); continue; }
        let path = u.sub_string(origin.len());
        let r = atk_send(engine, http_set_request_line(req0, "GET", path), "script");
        if r.status < 400 { sources.push(http_body(r.response)); fetched += 1; }
    }
    let found = [];
    let visible = [];
    let server_leak = [];
    for body in sources {
        for pair in [["auth0", "clientId"], ["firebase", "apiKey"], ["supabase", "anonKey"]] {
            let re = "(?i)" + pair[0] + "[^\\n]{0,160}" + pair[1];
            if regex_is_match(re, body) {
                if !(pair[0] in found) { found.push(pair[0]); }
                visible.push(pair[0] + " " + pair[1]);
            }
        }
        if regex_is_match("(?i)auth0[^\"']*(client_secret|clientSecret)\\s*[:=]\\s*[\"'][^\"']+", body) { server_leak.push("auth0 client_secret"); }
        if regex_is_match("(?i)(service_role|serviceRole)[^\"']{0,80}eyJ", body) { server_leak.push("supabase service_role JWT"); }
        if regex_is_match("(?i)firebase[^\"']*(private_key|privateKey|refresh_token)\\s*[:=]", body) { server_leak.push("firebase admin credential"); }
        if regex_is_match("(?i)service_account[^\\n]{0,80}\"private_key\"", body) { server_leak.push("google service account key"); }
        for m in regex_captures_all("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}", body) {
            let tok = `${m[0]}`;
            let dec = ();
            try { dec = jwt_decode(tok); } catch { continue; }
            if type_of(dec.payload) == "map" {
                let role = "";
                if "role" in dec.payload.keys() { role = `${dec.payload.role}`; }
                if "app_metadata" in dec.payload.keys() && type_of(dec.payload.app_metadata) == "map" && "role" in dec.payload.app_metadata.keys() {
                    role = `${dec.payload.app_metadata.role}`;
                }
                if role == "service_role" || role == "admin" {
                    server_leak.push("JWT with role " + role);
                } else if role != "" {
                    visible.push("JWT role " + role);
                }
            }
        }
    }
    if server_leak.len() > 0 {
        return finish(engine, "confirmed", "server credential in the client bundle: " + atk_join(server_leak, ", "), server_leak, 10);
    }
    if visible.len() > 0 || found.len() > 0 {
        return finish(engine, "not_shown", "visible provider configuration only (no server credential)", visible, 10);
    }
    finish(engine, "open", "no identity-platform configuration seen; scripts fetched: " + fetched, [], 10);
}

fn handle_response(req, interesting) {}

fn collect_matches(body, provider, key, visible, found) {
    if regex_is_match(`(?i)${provider}[^\n]{0,160}${key}`, body) {
        if !(provider in found) { found.push(provider); }
        visible.push(provider + " " + key);
    }
}

fn req_target(req) {
    let line = req.split("\n")[0];
    line.trim();
    let parts = line.split(" ");
    if parts.len() > 1 { parts[1] } else { "/" }
}

fn finish(engine, verdict, reason, seen, max) {
    print(json_encode(#{
        verdict: verdict, reason: reason, seen: seen, sent: engine.state("sent"), max_sent: max,
        next: atk_next("fuzz-params", "list")
    }));
}
