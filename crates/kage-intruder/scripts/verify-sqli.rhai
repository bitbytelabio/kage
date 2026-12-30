// SQL injection check of one insertion point: base_input "point=<id>" of target.req (as fuzz-params lists it). After two unchanged requests sends pairs of a payload that breaks SQL and one that mends it (' and '', 5- and 5-0, ' and '||', false and true conditions), repeats a pair that shows a difference (at most 45 requests) and prints one JSON verdict line last: confirmed (with a database error), likely, filtered, not_detected or inconclusive.
fn queue_requests(target, wordlists) {
    let point = target.base_input;
    point.trim();
    if !point.starts_with("point=") { throw "verify-sqli: base_input must be point=<id>"; }
    point = point.sub_string(6);
    let value = ();
    for p in http_insertion_points(target.req) { if p.id == point { value = p.value; } }
    if value == () { throw "verify-sqli: unknown insertion point " + point; }
    if atk_whole_doc(value) {
        print(`{"verdict":"inconclusive","outcome":"open","reason":"point is the whole GraphQL document; use an argument point from fuzz-params list","sent":0,"unsent":[],"next":${json_encode(atk_next("fuzz-params", "list"))}}`);
        return;
    }

    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, max_retries_per_request: 0, timeout: 40 });
    engine.set_state("sent", 0);
    engine.set_state("point", point);
    engine.set_state("value", value);
    engine.set_state("db_error", "");
    engine.set_state("wrong", ());
    let base = probe(engine, "", "baseline");
    let again = probe(engine, "", "baseline");
    if base.status == 0 || again.status == 0 { return finish(engine, "inconclusive", ()); }
    if block_page(http_body(base.response)) { return finish(engine, "filtered", ()); }
    // A page that changes by itself cannot show what an expression changed, only an error.
    engine.set_state("steady", same(base, again, "", ""));

    let verdicts = [];
    for pair in pairs(value) {
        let trials = [[page(engine, base, pair.kind, pair.broken), page(engine, base, pair.kind, pair.mended)]];
        let verdict = sqli_verdict(pair.kind, trials);
        if verdict == "inconclusive" {
            // In the reverse order, so a fault on every n-th request does not pass.
            for repeat in 0..2 {
                let mended = page(engine, base, pair.kind, pair.mended);
                trials.push([page(engine, base, pair.kind, pair.broken), mended]);
                verdict = sqli_verdict(pair.kind, trials);
                if verdict != "confirmed" && verdict != "likely" { break; }
            }
        }
        if verdict == "confirmed" || verdict == "likely" { return finish(engine, verdict, pair); }
        verdicts.push(verdict);
    }
    let outcome = "not_detected";
    if "filtered" in verdicts { outcome = "filtered"; }
    else if "inconclusive" in verdicts { outcome = "inconclusive"; }
    finish(engine, outcome, ());
}

fn handle_response(req, interesting) {}

fn pairs(value) {
    let list = [#{ kind: "quote", broken: "'", mended: "''" }];
    if regex_is_match("^-?[0-9]{1,18}$", value) {
        list.push(#{ kind: "value", broken: "-", mended: "-0" });
    }
    for join in ["'||'", "' '", "'+'"] {
        list.push(#{ kind: "value", broken: "'", mended: join });
    }
    list.push(#{ kind: "value", broken: "' AND '1'='2", mended: "' AND '1'='1" });
    list.push(#{ kind: "value", broken: " AND 1=2", mended: " AND 1=1" });
    list
}

fn finish(engine, verdict, pair) {
    let shown = if pair == () { "null" } else { json_encode([pair.broken, pair.mended]) };
    let outcome = if verdict == "confirmed" || verdict == "likely" { "confirmed" } else if verdict == "not_detected" { "not_shown" } else { "open" };
    print(`{"verdict":"${verdict}","outcome":"${outcome}","payloads":${shown},"db_error":${json_encode(engine.state("db_error"))},"sent":${engine.state("sent")},"unsent":["time-based SLEEP pair","OAST callback pair"],"next":${json_encode(atk_next("oracle", "point=" + engine.state("point") + "\ntrue=' AND ({expr})\nfalse=' AND NOT ({expr})\nmode=exists\nexpr=1=1"))}}`);
}

fn probe(engine, payload, label) {
    let req = http_insert(target.req, engine.state("point"), engine.state("value") + payload);
    let r = engine.send(req, (), #{ literal: true, label: label });
    engine.set_state("sent", engine.state("sent") + 1);
    table.add(r);
    r
}

// The page `payload` got, as `sqli_verdict` names it.
fn page(engine, base, kind, payload) {
    let r = probe(engine, payload, payload);
    let name = read(engine, base, kind, payload, r);
    r.label = `${payload} -> ${name}`;
    name
}

fn read(engine, base, kind, payload, r) {
    if r.status == 0 { return "lost"; }
    let body = http_body(r.response);
    let base_body = http_body(base.response);
    // A rate limit says nothing about the payload.
    if r.status == 429 && base.status != 429 { return "lost"; }
    if block_page(body) && !block_page(base_body) { return "blocked"; }
    let error = sql_error(body);
    if error != "" && sql_error(base_body) == "" {
        engine.set_state("db_error", error);
        return "db_error";
    }
    // Statuses filters block with, and applications refuse with.
    if r.status != base.status && r.status in [403, 406, 418, 451, 501, 999] {
        return if refuses(engine, r, payload) { "other" } else { "blocked" };
    }
    if r.status >= 500 && base.status < 500 { return "error"; }
    if !engine.state("steady") { return if kind == "quote" { "other" } else { "lost" }; }
    let value = engine.state("value");
    if same(base, r, value + payload, value) { "same" } else { "other" }
}

// Whether the application itself refuses with the page `r`, the answer to `payload`: a wrong but harmless value gets it too. Sends that value once.
fn refuses(engine, r, payload) {
    let value = engine.state("value");
    let wrong = if regex_is_match("^-?[0-9]+$", value) { "" + atk_num(10000, 99999) } else { atk_word(10) };
    if engine.state("wrong") == () { engine.set_state("wrong", probe(engine, wrong, "wrong value")); }
    let control = engine.state("wrong");
    control.status == r.status
        && plain(http_body(control.response), value + wrong, value) == plain(http_body(r.response), value + payload, value)
}

fn block_page(body) {
    regex_is_match("(?i)request (was |has been |is )?(blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (was )?detected", body)
}

fn same(a, b, written, value) {
    a.status == b.status
        && plain(location(a), written, value) == plain(location(b), written, value)
        && plain(http_body(a.response), written, value) == plain(http_body(b.response), written, value)
}

fn location(r) {
    let v = http_header(r.response, "Location");
    if v == () { "" } else { v }
}

// `text` without what changes by itself: dates, times, ids and tokens.
fn mask(text) {
    regex_replace_all("[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]+)?)?|(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})|(?i:[0-9a-f]{16,})|[A-Za-z0-9_]{24,}|[0-9]{10,}", text, "~")
}

// `text` with every form of the echoed `written` turned back into `value`, masked.
fn plain(text, written, value) {
    let text = mask(text);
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
        let value = mask(value);
        for form in forms { text.replace(mask(form), value); }
    }
    text
}

fn sql_errors() {
    [
        "You have an error in your SQL syntax", "SQL syntax.*MySQL", "Warning.*mysqli?_",
        "MySqlClient\\.", "PostgreSQL.*ERROR", "Warning.*\\Wpg_", "Npgsql\\.",
        "syntax error at or near", "unterminated quoted string", "ORA-[0-9]{5}",
        "quoted string not properly terminated", "SQLite/JDBCDriver", "SQLite\\.Exception",
        "SQLITE_ERROR", "sqlite3\\.OperationalError", "Unclosed quotation mark after the character string",
        "Microsoft SQL Native Client error", "\\[SQL Server\\]", "ODBC SQL Server Driver",
        "SQLSTATE\\[", "Incorrect syntax near", "DB2 SQL error", "SQLCODE=-?[0-9]+",
        "org\\.hsqldb\\.jdbc", "org\\.h2\\.jdbc", "Sybase message", "com\\.mysql\\.jdbc",
        "org\\.postgresql\\.util\\.PSQLException", "Microsoft OLE DB Provider for SQL Server",
        "near \".+\": syntax error"
    ]
}

fn sql_error(body) {
    for re in sql_errors() {
        let m = regex_find(re, body);
        if m != () {
            return m;
        }
    }
    ""
}
