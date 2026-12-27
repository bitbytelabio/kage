// Helpers shared by the built-in active checks (prepended to each check, after the job's
// `fn kg_strength()`, which returns "low", "medium" or "high").

// `max` scaled by the scan strength: a quarter at low (at least 1), twice at high.
fn kg_scale(max) {
    let s = kg_strength();
    if s == "low" {
        let n = max / 4;
        if n < 1 { 1 } else { n }
    } else if s == "high" {
        max * 2
    } else {
        max
    }
}

// The first insertion points of the exchange: `max` of them, scaled by the strength.
fn kg_points(ex, max) {
    let max = kg_scale(max);
    let ps = scan.points(ex.id).items;
    if ps.len() > max {
        ps.truncate(max);
    }
    ps
}

// The payloads to try: the first third (at least one) at low strength, all otherwise.
fn kg_take(list) {
    if kg_strength() == "low" {
        let n = list.len() / 3;
        if n < 1 { n = 1; }
        list.truncate(n);
    }
    list
}

// Time-based payloads: none at low strength (each costs seconds), all otherwise.
fn kg_time(list) {
    if kg_strength() == "low" { [] } else { list }
}

// Payloads from the URL validation bypass cheat sheet (`scan.url_bypass(list, opts)`) a check
// adds to its own: none at low strength, the first `n` at medium, all at high.
fn kg_url_bypass(list, opts, n) {
    let s = kg_strength();
    if s == "low" {
        return [];
    }
    if s == "medium" {
        opts.max = n;
    }
    let payloads = [];
    for i in scan.url_bypass(list, opts).items {
        payloads.push(i.payload);
    }
    payloads
}

// Vectors (maps of `scan.xss_cheatsheet`) a check adds to its own: none at low strength, the
// first `n` at medium, all at high.
fn kg_xss(category, opts, n) {
    let s = kg_strength();
    if s == "low" {
        return [];
    }
    if s == "medium" {
        opts.max = n;
    }
    scan.xss_cheatsheet(category, opts).items
}

// The first of `items` whose code, sent as `prefix + code`, comes back verbatim in an HTML
// response: #{r, item}, or () when none does.
fn kg_xss_reflects(ex, p, prefix, items) {
    kg_xss_reflects_in(ex, p, prefix, items, "")
}

// Like `kg_xss_reflects`, but the body before the code's first occurrence must match regex
// `before` (anchored at its end), so the code lands in the context it was chosen for.
fn kg_xss_reflects_in(ex, p, prefix, items, before) {
    for it in items {
        let r = scan.probe(ex.id, p.id, prefix + it.code);
        if !kg_html(r) {
            continue;
        }
        let i = r.body.index_of(it.code);
        if i >= 0 && (before == "" || regex_is_match(before + "$", r.body.sub_string(0, i))) {
            return #{r: r, item: it};
        }
    }
    ()
}

// `list` joined by `sep` (the engine has no array `join`).
fn kg_join(list, sep) {
    let text = "";
    for i in 0..list.len() {
        if i > 0 {
            text += sep;
        }
        text += list[i];
    }
    text
}

// A short random marker.
fn kg_token() {
    "kg" + hex_encode(random_bytes(4))
}

// Up to 160 characters of `body` around `needle` ("" when absent).
fn kg_around(body, needle) {
    let i = body.index_of(needle);
    if i < 0 {
        return "";
    }
    let start = if i > 60 { i - 60 } else { 0 };
    body.sub_string(start, 160)
}

// The first value of response header `name`, or "".
fn kg_header(r, name) {
    let want = name.to_lower();
    for h in r.headers {
        if h[0].to_lower() == want {
            return h[1];
        }
    }
    ""
}

// An issue map for job scan (exchange = the probe that proved it).
fn kg_issue(rule, title, severity, confidence, p, r, evidence, detail, cwe, remediation) {
    #{
        rule: rule,
        title: title + " in " + p.kind + " " + p.name,
        severity: severity,
        confidence: confidence,
        evidence: evidence,
        detail: detail,
        cwe: cwe,
        remediation: remediation,
        exchange: r.x
    }
}

// Random integer in lo..hi (hi exclusive, hi - lo ≤ 65536).
fn kg_rand(lo, hi) {
    let b = random_bytes(2);
    lo + (b[0] * 256 + b[1]) % (hi - lo)
}

// `scheme://host[:port]` of an exchange row.
fn kg_origin(ex) {
    regex_find("^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]+", ex.url)
}

// Request target (path and query) of an exchange row.
fn kg_target(ex) {
    let t = ex.url.sub_string(kg_origin(ex).len());
    if t == "" { "/" } else { t }
}

// Path without the query.
fn kg_path(ex) {
    let t = kg_target(ex);
    let q = t.index_of("?");
    if q < 0 { t } else { t.sub_string(0, q) }
}

// Query string without `?` ("" when none).
fn kg_query(ex) {
    let t = kg_target(ex);
    let q = t.index_of("?");
    if q < 0 { "" } else { t.sub_string(q + 1) }
}

// `target` with the encoded `pair` appended to its query.
fn kg_add_query(target, pair) {
    if target.contains("?") { target + "&" + pair } else { target + "?" + pair }
}

// Whether a probe answered HTML.
fn kg_html(r) {
    kg_header(r, "content-type").to_lower().contains("html")
}

// Response similarity of two probes (0..1).
fn kg_similar(a, b) {
    diff(a.x, b.x).similarity
}

// First value of request header `name` of the effective request (including any active scan
// `--persona`), falling back to the recorded exchange's headers, or "".
fn kg_req_header(ex, name) {
    let want = name.to_lower();
    let sp = scan.points(ex.id);
    let hdrs = if "headers" in sp { sp.headers } else { history.request(ex.id).headers };
    for h in hdrs {
        if h[0].to_lower() == want {
            return h[1];
        }
    }
    ""
}

// A GET of `path` on the exchange's origin (method, target and body replaced).
fn kg_get(ex, path) {
    scan.probe(ex.id, "", "", #{method: "GET", path: path, body: "", del_header: ["Content-Type"]})
}

// An issue about the whole request (no insertion point): deduplicated per endpoint and title.
fn kg_req_issue(rule, title, severity, confidence, r, evidence, detail, cwe, remediation) {
    #{
        rule: rule,
        title: title,
        severity: severity,
        confidence: confidence,
        evidence: evidence,
        detail: detail,
        cwe: cwe,
        remediation: remediation,
        exchange: r.x
    }
}

// An issue about one URL (host-level findings): deduplicated by that URL.
fn kg_url_issue(rule, title, severity, confidence, r, evidence, detail, cwe, remediation) {
    #{
        rule: rule,
        title: title,
        severity: severity,
        confidence: confidence,
        evidence: evidence,
        detail: detail,
        cwe: cwe,
        remediation: remediation,
        exchange: r.x,
        url: r.url
    }
}

// A blind out-of-band probe: skipped (not fatal) when no OAST server is usable or the
// session's scope refuses it, so the check's other findings still land.
fn kg_blind(ex_id, point, payload, opts) {
    try {
        scan.probe(ex_id, point, payload, opts);
    } catch (e) {
        if !(type_of(e) == "map" && (e.code == "oast_unconfigured" || e.code == "oast_public" || e.code == "scope_blocked")) {
            throw e;
        }
    }
}

// A probe the session's scope may refuse (a Host naming another server under
// scope.enforce): `()` when refused, so the check's other probes still run.
fn kg_probe_scoped(ex_id, point, payload, opts) {
    try {
        return scan.probe(ex_id, point, payload, opts);
    } catch (e) {
        if type_of(e) == "map" && e.code == "scope_blocked" {
            return ();
        }
        throw e;
    }
}

// Whether `url` is on exactly `origin` (no longer host, no other port).
fn kg_under(origin, url) {
    if !url.starts_with(origin) {
        return false;
    }
    let rest = url.sub_string(origin.len());
    rest == "" || rest.starts_with("/") || rest.starts_with("?") || rest.starts_with("#")
}

// `browser.trace(url, tok, post_message)`: () when the job has no browser (--browser), so the
// DOM checks skip; any other failure stops the check.
fn kg_trace(url, tok, post_message) {
    try {
        return browser.trace(url, tok, post_message);
    } catch (e) {
        if type_of(e) == "map" && e.code == "browser_unconfigured" {
            return ();
        }
        throw e;
    }
}

// Whether raw query key `k` names decoded parameter `name`.
fn kg_key_is(k, name) {
    if k == name {
        return true;
    }
    try { url_decode(k) == name } catch { false }
}

// `v` safe as one query value: `%`, `&`, `#`, `+` and space escaped; the rest raw.
fn kg_query_value(v) {
    v.replace("%", "%25");
    v.replace("&", "%26");
    v.replace("#", "%23");
    v.replace("+", "%2B");
    v.replace(" ", "%20");
    v
}

// The exchange URL with query parameter `name` set to `value` (escaped; appended when absent).
fn kg_set_query(ex, name, value) {
    let pairs = [];
    let seen = false;
    let q = kg_query(ex);
    let value = kg_query_value(value);
    if q != "" {
        for pair in q.split("&") {
            let i = pair.index_of("=");
            let k = if i < 0 { pair } else { pair.sub_string(0, i) };
            if !seen && kg_key_is(k, name) {
                pairs.push(k + "=" + value);
                seen = true;
            } else {
                pairs.push(pair);
            }
        }
    }
    if !seen {
        pairs.push(kg_query_value(name) + "=" + value);
    }
    kg_origin(ex) + kg_path(ex) + "?" + kg_join(pairs, "&")
}

// Whether `r` is, by its text, the block page of a filter in front of the application, and `base`
// is not.
fn kg_block_page(r, base) {
    let re = "(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected";
    regex_is_match(re, r.body) && !regex_is_match(re, base.body)
}

// Whether `r` has a status filters block with. Applications refuse with the same ones.
fn kg_block_status(r, base) {
    r.status != base.status && r.status in [403, 406, 418, 451, 501, 999]
}

// `text` without what changes by itself: dates, times, ids and tokens.
fn kg_mask(text) {
    regex_replace_all("[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]+)?)?|(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})|(?i:[0-9a-f]{16,})|[A-Za-z0-9_]{24,}|[0-9]{10,}", text, "~")
}

// `text` with every form of the echoed `written` turned back into `value`, masked.
fn kg_plain(text, written, value) {
    let text = kg_mask(text);
    if written != "" {
        let json = json_encode(written);
        let html = written;
        html.replace("&", "&amp;");
        html.replace("<", "&lt;");
        html.replace(">", "&gt;");
        html.replace("\"", "&quot;");
        let forms = [written, json.sub_string(1, json.len() - 2), url_encode(written)];
        for quote in ["'", "&#39;", "&#039;", "&#x27;", "&apos;"] {
            let form = html;
            form.replace("'", quote);
            forms.push(form);
        }
        let value = kg_mask(value);
        for form in forms {
            text.replace(kg_mask(form), value);
        }
    }
    text
}

// Whether `r`, the answer to `written` in place of `value`, is the page `base`.
fn kg_same(base, r, written, value) {
    if r.status != base.status
        || kg_plain(kg_header(r, "location"), written, value) != kg_plain(kg_header(base, "location"), written, value)
    {
        return false;
    }
    kg_similar(base, r) >= 0.95 || kg_plain(r.body, written, value) == kg_plain(base.body, written, value)
}

// `template` with its delay: {s} in seconds, {n} one more (the count of `ping`), {ms}.
fn kg_delay_payload(template, seconds) {
    template.replace("{s}", "" + seconds);
    template.replace("{n}", "" + (seconds + 1));
    template.replace("{ms}", "" + seconds * 1000);
    template
}

// The first of `templates` (see `kg_delay_payload`) whose delay the server really waits for, as
// #{r, evidence}, or (). Asks for 3 and then 6 seconds, each between two answers without a
// delay (the fastest of up to three); a payload that is not late costs one request.
fn kg_delay_confirm(ex, p, templates, base) {
    if base.ms > 3000 {
        return ();
    }
    let before = base.ms;
    for template in kg_time(templates) {
        let controls = [before];
        let delayed = [];
        for seconds in [3, 6] {
            let payload = kg_delay_payload(template, seconds);
            // A sleep in a condition runs once per row, so it may last a multiple of the delay.
            let r = scan.probe(ex.id, p.id, p.value + payload, #{timeout: 60});
            delayed.push([seconds * 1000, r.ms]);
            // As if the next control were as fast as the last one.
            if timing_verdict(controls + [before], delayed) == "not_delayed" {
                break;
            }
            let without = p.value + kg_delay_payload(template, 0);
            before = scan.probe(ex.id, p.id, without).ms;
            let verdict = timing_verdict(controls + [before], delayed);
            // Only that control speaks against the delay: it may have been slow by chance.
            for retry in 0..2 {
                if verdict != "not_delayed" { break; }
                let again = scan.probe(ex.id, p.id, without).ms;
                if again < before { before = again; }
                verdict = timing_verdict(controls + [before], delayed);
            }
            controls.push(before);
            if verdict == "confirmed" {
                return #{
                    r: r,
                    evidence: "payload " + payload + " took " + r.ms + " ms, with a 3 s delay " + delayed[0][1]
                        + " ms, without a delay " + kg_join(controls, ", ") + " ms"
                };
            }
            if verdict == "not_delayed" {
                break;
            }
        }
    }
    ()
}
