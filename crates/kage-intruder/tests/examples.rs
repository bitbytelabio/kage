//! The bundled example scripts against small HTTP/1.1 targets.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_intruder::{LogSink, RunConfig, RunOutcome, SendSlot, SendSlots, TableRow, example, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Responses `serve` stored per cache key.
type Cache = Arc<Mutex<HashMap<String, String>>>;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Reads more bytes into `buf`; false once the peer closed.
async fn fill(tcp: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    match tcp.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
    }
}

/// `+` as space and `%HH` as the char of that code.
fn pct_decode(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match (b[i], hex) {
            (b'+', _) => out.push(' '),
            (b'%', Some(v)) => {
                out.push(char::from(v));
                i += 2;
            }
            (c, _) => out.push(char::from(c)),
        }
        i += 1;
    }
    out
}

/// Backslash escapes: `\xHH` and `\uHHHH` as that char, `\c` as `c`.
fn unescape(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let code = |at: usize, len: usize| -> Option<char> {
        let digits: String = chars.get(at..at + len)?.iter().collect();
        if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
    };
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 == chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let next = chars[i + 1];
        let (decoded, used) = match next {
            'x' => code(i + 2, 2).map_or((next, 2), |c| (c, 4)),
            'u' => code(i + 2, 4).map_or((next, 2), |c| (c, 6)),
            _ => (next, 2),
        };
        out.push(decoded);
        i += used;
    }
    out
}

/// A trailing backslash, or an apostrophe not doubled and not after a backslash.
fn sql_broken(value: &str) -> bool {
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.next().is_none() => return true,
            '\'' if chars.next() != Some('\'') => return true,
            _ => {}
        }
    }
    false
}

/// Status, extra headers and body for one request. Paths of the newer examples are
/// longer than four letters, beyond what the bruteforce example reaches.
async fn answer(target: &str, head: &str, body: &str, cache: &Cache) -> (u16, String, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|p| p.split_once('=').filter(|(n, _)| *n == name))
            .map_or("", |(_, v)| v)
    };
    match path {
        "/csrf-form" => {
            let mut cache = cache.lock().expect("cache lock");
            let n = cache
                .get("csrf-n")
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0)
                + 1;
            cache.insert("csrf-n".to_owned(), n.to_string());
            cache.insert(format!("csrf:t{n}"), format!("s{n}"));
            return (
                200,
                format!("Set-Cookie: session=s{n}; Path=/\r\n"),
                format!(
                    "<form><input name=\"csrf_token\" value=\"decoy\"><input type=\"hidden\" name=\"csrf\" value=\"t{n}\"></form>"
                ),
            );
        }
        "/csrf-post" => {
            let form = |name: &str| {
                body.split('&')
                    .find_map(|p| p.split_once('=').filter(|(n, _)| *n == name))
                    .map_or("", |(_, v)| v)
            };
            let session = head.split("\r\n").skip(1).find_map(|line| {
                let (n, v) = line.split_once(':')?;
                n.trim().eq_ignore_ascii_case("cookie").then(|| {
                    v.split(';')
                        .find_map(|c| c.trim().strip_prefix("session="))
                        .map(str::to_owned)
                })?
            });
            let stored = cache
                .lock()
                .expect("cache lock")
                .remove(&format!("csrf:{}", form("csrf")));
            return if stored.is_some() && stored == session {
                (200, String::new(), format!("ok {}", form("password")))
            } else {
                (400, String::new(), "Invalid CSRF token".to_owned())
            };
        }
        "/bucket" if query.split('&').any(|p| p == "debug=1") => {
            return (200, String::new(), "debug on".to_owned());
        }
        "/headers" => {
            let header = |name: &str| {
                head.split("\r\n").skip(1).find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| v.trim().to_owned())
                })
            };
            if let Some(host) = header("x-forwarded-host") {
                return (
                    200,
                    String::new(),
                    format!("<a href=\"//{host}/\">home</a>"),
                );
            }
            if header("x-original-url").is_none() {
                return (200, String::new(), "<a href=\"//t/\">home</a>".to_owned());
            }
        }
        "/unescape" => {
            return (
                200,
                String::new(),
                format!("<p>{}</p>", unescape(&pct_decode(param("q")))),
            );
        }
        "/fuzz" => {
            return if body.contains('\'') {
                (500, String::new(), "error\n".to_owned())
            } else {
                (200, String::new(), "ok\n".to_owned())
            };
        }
        "/sqli" => {
            return if sql_broken(&pct_decode(param("q"))) {
                (
                    500,
                    String::new(),
                    "SQL syntax error\nnear line 1\n".to_owned(),
                )
            } else {
                (200, String::new(), "ok\n".to_owned())
            };
        }
        "/cache" => {
            let keyed: Vec<&str> = query
                .split('&')
                .filter(|p| !p.starts_with("utm_content="))
                .collect();
            let key = format!("{path}?{}", keyed.join("&"));
            let stored = format!("<p>{}</p>", param("utm_content"));
            let page = cache
                .lock()
                .expect("cache lock")
                .entry(key)
                .or_insert(stored)
                .clone();
            return (200, String::new(), page);
        }
        "/fat-get" => {
            let value = if body.is_empty() {
                param("q")
            } else {
                body.strip_prefix("q=").unwrap_or(body)
            };
            let stored = format!("<p>{value}</p>");
            let page = cache
                .lock()
                .expect("cache lock")
                .entry(target.to_owned())
                .or_insert(stored)
                .clone();
            return (200, String::new(), page);
        }
        "/contract" => {
            let json: serde_json::Value = match serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => {
                    return (
                        400,
                        "Content-Type: text/plain\r\n".to_owned(),
                        "bad json".to_owned(),
                    );
                }
            };
            let obj = json.as_object();
            match obj.and_then(|o| o.get("email")) {
                None => {
                    return (
                        422,
                        "Content-Type: application/json\r\n".to_owned(),
                        r#"{"error":"email is required"}"#.to_owned(),
                    );
                }
                Some(serde_json::Value::String(email)) => {
                    let mut out = serde_json::Map::new();
                    out.insert("email".into(), serde_json::Value::String(email.clone()));
                    if let Some(role) = obj.and_then(|o| o.get("role")) {
                        out.insert("role".into(), role.clone());
                    }
                    return (
                        200,
                        "Content-Type: application/json\r\n".to_owned(),
                        serde_json::Value::Object(out).to_string(),
                    );
                }
                Some(_) => {
                    return (
                        400,
                        "Content-Type: application/json\r\n".to_owned(),
                        r#"{"error":"email must be a string"}"#.to_owned(),
                    );
                }
            }
        }
        "/time" => {
            let ms: u64 = param("ms").parse().unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            return (200, String::new(), "ok".to_owned());
        }
        "/always300" => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            return (200, String::new(), "ok".to_owned());
        }
        "/notime" => {
            return (200, String::new(), "ok".to_owned());
        }
        "/redeem" => {
            let number = |name: &str| param(name).parse::<u16>().expect(name);
            let mut cache = cache.lock().expect("cache lock");
            let used = cache.len();
            cache.insert(used.to_string(), String::new());
            return if used < usize::from(number("passes")) {
                (200, String::new(), "credited".to_owned())
            } else {
                (number("then"), String::new(), "used up".to_owned())
            };
        }
        // Each a page over a query with `v` in it, as text or as a number.
        "/sql-text" | "/sql-uncured" | "/sql-waf" | "/sql-silent" => {
            let v = pct_decode(param("v"));
            let open = v.matches('\'').count() % 2 == 1;
            return match path {
                "/sql-text" if open => (500, String::new(), "SQLSTATE[42000]: near".to_owned()),
                "/sql-silent" if open => (500, String::new(), "Internal error".to_owned()),
                "/sql-uncured" if v.contains('\'') => (500, String::new(), "oops".to_owned()),
                "/sql-waf" if v.contains('\'') => (403, String::new(), "Forbidden".to_owned()),
                _ => (200, String::new(), format!("results for {v}")),
            };
        }
        // Refuses what is no known key.
        "/sql-key" => {
            let v = pct_decode(param("v"));
            return if v == "KEY" || v.ends_with("' AND '1'='1") {
                (200, String::new(), "welcome".to_owned())
            } else {
                (403, String::new(), "invalid key".to_owned())
            };
        }
        // Its rate limit hits the escaped quote.
        "/sql-limited" => {
            let v = pct_decode(param("v"));
            return match v.strip_prefix("shoes") {
                Some("'") => (500, String::new(), "SQLSTATE[42000]: near".to_owned()),
                Some("''") => (429, String::new(), "Slow down".to_owned()),
                _ => (200, String::new(), "results".to_owned()),
            };
        }
        "/sql-number" => {
            let v = pct_decode(param("v"));
            let item = if matches!(v.as_str(), "5" | "5-0") {
                "a shoe"
            } else {
                "nothing"
            };
            return (200, String::new(), format!("item {v}: {item}"));
        }
        // The page is another one every time.
        "/sql-unsteady" => {
            let mut cache = cache.lock().expect("cache lock");
            let n = cache.len();
            cache.insert(n.to_string(), String::new());
            return (200, String::new(), "word ".repeat(n));
        }
        "/checkuse"
        | "/checkuse-safe"
        | "/checkuse-trap"
        | "/checkuse-escaped"
        | "/checkuse-fulltext"
        | "/checkuse-ldap"
        | "/checkuse-ldap-safe"
        | "/checkuse-cmdi"
        | "/checkuse-cmdi-safe" => {
            let v = pct_decode(param("q"));
            if path == "/checkuse-safe" {
                return (200, String::new(), format!("results for {v}"));
            }
            if path == "/checkuse-escaped" {
                let esc = v
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&#39;");
                return (200, String::new(), format!("results for {esc}"));
            }
            if path == "/checkuse-fulltext" {
                let body = if v.contains("(2=2)") {
                    "2 results"
                } else if v.contains("(1=2)") || v.contains("NOT (1=1)") {
                    "0 results"
                } else if v.contains("(1=1)") {
                    "1 result"
                } else {
                    "5 results"
                };
                return (200, String::new(), body.to_owned());
            }
            if path == "/checkuse-ldap-safe" {
                return (200, String::new(), "{\"count\":1}".to_owned());
            }
            if path == "/checkuse-ldap" {
                let body = if v.contains("*)(uid=*") || v.contains("*)(cn=*") {
                    "{\"count\":1}"
                } else if v.contains("*)(uid=") {
                    "{\"count\":0}"
                } else {
                    "{\"count\":1}"
                };
                return (200, String::new(), body.to_owned());
            }
            if path == "/checkuse-cmdi-safe" {
                return (200, String::new(), "ok".to_owned());
            }
            if path == "/checkuse-cmdi" {
                if v.contains("sleep 1") {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    return (200, String::new(), "uid=33(www)".to_owned());
                }
                return (200, String::new(), "ok".to_owned());
            }
            if path == "/checkuse-trap" {
                let mut cache = cache.lock().expect("cache lock");
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), "word ".repeat(n));
            }
            if v.contains("NOT (1=1)") || v.contains("(1=2)") {
                return (200, String::new(), format!("results for {v}"));
            }
            if v.contains("(1=1)") || v.contains("(2=2)") {
                return (200, String::new(), format!("rows for {v}"));
            }
            return (200, String::new(), format!("results for {v}"));
        }
        "/oracle" | "/oracle-safe" | "/oracle-trap" => {
            let v = pct_decode(param("q"));
            if path == "/oracle-safe" {
                return (200, String::new(), "same page".to_owned());
            }
            if path == "/oracle-trap" {
                let mut cache = cache.lock().expect("cache lock");
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), "page ".repeat(n));
            }
            return if v.contains("NOT (1=1)") || v.contains("'1'='2") {
                (200, String::new(), "no row".to_owned())
            } else if v.contains("(1=1)") {
                (200, String::new(), "yes row".to_owned())
            } else {
                (200, String::new(), "no row".to_owned())
            };
        }
        "/oracle-value" => {
            let v = pct_decode(param("q"));
            let neg = v.contains("NOT (");
            let base_yes = if v.contains("(1=2)") {
                false
            } else if v.contains("(1=1)") {
                true
            } else if let Some(c) = regex::Regex::new(r#"LENGTH\(\("hi"\)\) >= (\d+)"#)
                .ok()
                .and_then(|re| re.captures(&v))
            {
                2 >= c[1].parse::<i32>().unwrap_or(0)
            } else if let Some(c) =
                regex::Regex::new(r#"ASCII\(SUBSTRING\(\("hi"\), (\d+), 1\)\) >= (\d+)"#)
                    .ok()
                    .and_then(|re| re.captures(&v))
            {
                let pos = c[1].parse::<usize>().unwrap_or(1);
                let mid = c[2].parse::<u8>().unwrap_or(0);
                "hi".as_bytes()
                    .get(pos.saturating_sub(1))
                    .is_some_and(|b| *b >= mid)
            } else {
                false
            };
            let yes = if neg { !base_yes } else { base_yes };
            return (
                200,
                String::new(),
                if yes {
                    "yes row".to_owned()
                } else {
                    "no row".to_owned()
                },
            );
        }
        "/readers" | "/readers-safe" | "/readers-trap" => {
            let v = pct_decode(param("path"));
            if path == "/readers-trap" {
                let mut cache = cache.lock().expect("cache lock");
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), "page ".repeat(n));
            }
            if path == "/readers-safe" {
                return if v == "report.pdf" {
                    (200, String::new(), "report content".to_owned())
                } else {
                    (404, String::new(), "not found".to_owned())
                };
            }
            return if v == "report.pdf" {
                (200, String::new(), "report content".to_owned())
            } else if v.ends_with("etc/hostname") && v.contains("../") {
                (200, String::new(), "testhost.local".to_owned())
            } else if v == "/media/../billing" {
                (200, String::new(), "billing page".to_owned())
            } else {
                (404, String::new(), "not found".to_owned())
            };
        }
        "/reach" | "/reach-safe" | "/reach-trap" | "/reach-vuln" | "/reach-public" => {
            let u = pct_decode(param("url"));
            return if u.contains(":1/") {
                (200, String::new(), "error: connection refused".to_owned())
            } else if path == "/reach-trap" {
                (200, String::new(), u.clone())
            } else if path == "/reach-safe" {
                (200, String::new(), "error: connection refused".to_owned())
            } else if u.contains("127.0.0.1") || u.contains("file://") {
                (200, String::new(), "internal content: secret".to_owned())
            } else {
                (200, String::new(), "error: connection refused".to_owned())
            };
        }
        "/authz" | "/authz-safe" | "/authz-trap" | "/authz-vuln" | "/authz-public" => {
            let id = pct_decode(param("id"));
            let cookie = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("cookie")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            if id == "999999" {
                return (404, String::new(), "not found".to_owned());
            }
            return if path == "/authz-trap" {
                (200, String::new(), "FORBIDDEN".to_owned())
            } else if path == "/authz-safe" {
                if cookie.contains("owner=alice") {
                    (200, String::new(), "invoice 1 owner data".to_owned())
                } else {
                    (403, String::new(), "denied".to_owned())
                }
            } else if cookie.is_empty() {
                (403, String::new(), "denied".to_owned())
            } else {
                (200, String::new(), "invoice 1 owner data".to_owned())
            };
        }
        "/bind" | "/bind-safe" | "/bind-trap" | "/bind-vuln" | "/bind-public"
            if head.starts_with("POST ") =>
        {
            let json: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let obj = json.as_object();
            return if path == "/bind-safe" || path == "/bind-trap" {
                let mut out = serde_json::Map::new();
                for k in ["email", "name"] {
                    if let Some(v) = obj.and_then(|o| o.get(k)) {
                        out.insert(k.into(), v.clone());
                    }
                }
                (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    serde_json::Value::Object(out).to_string(),
                )
            } else if let Some(o) = obj {
                (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    serde_json::Value::Object(o.clone()).to_string(),
                )
            } else {
                (400, String::new(), "bad json".to_owned())
            };
        }
        "/graphql" | "/graphql-safe" | "/graphql-trap" if head.starts_with("POST ") => {
            if path == "/graphql-trap" {
                let mut cache = cache.lock().expect("cache lock");
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), format!("rows {}", "x".repeat(n)));
            }
            if path == "/graphql-safe" {
                return (200, String::new(), "results".to_owned());
            }
            let neg = body.contains("NOT (");
            let yes = if neg {
                false
            } else {
                body.contains("(1=1)") || body.contains("(2=2)")
            };
            return if yes {
                (200, String::new(), "rows".to_owned())
            } else {
                (200, String::new(), "results".to_owned())
            };
        }
        "/race-balance-safe" | "/race-balance-vuln" if head.starts_with("POST ") => {
            let amount: i64 = param("amount").parse().unwrap_or(30);
            let mut cache = cache.lock().expect("cache lock");
            let key = format!("{path}:balance");
            let bal: i64 = cache.get(&key).and_then(|v| v.parse().ok()).unwrap_or(100);
            if path == "/race-balance-safe" {
                if bal < amount {
                    return (409, String::new(), "insufficient".to_owned());
                }
                cache.insert(key, (bal - amount).to_string());
                return (200, String::new(), "debited".to_owned());
            }
            cache.insert(key, (bal - amount).to_string());
            return (200, String::new(), "debited".to_owned());
        }
        "/race-balance-safe-state" | "/race-balance-vuln-state" => {
            let cache = cache.lock().expect("cache lock");
            let key = format!("{}:balance", path.trim_end_matches("-state"));
            let bal: i64 = cache.get(&key).and_then(|v| v.parse().ok()).unwrap_or(100);
            return (
                200,
                "Content-Type: application/json\r\n".to_owned(),
                format!("{{\"balance\":{bal}}}"),
            );
        }
        "/race-refund-safe" | "/race-refund-vuln" if head.starts_with("POST ") => {
            let amount: i64 = param("amount").parse().unwrap_or(60);
            let mut cache = cache.lock().expect("cache lock");
            let key = format!("{path}:refunded");
            let refunded: i64 = cache.get(&key).and_then(|v| v.parse().ok()).unwrap_or(0);
            if path == "/race-refund-safe" && refunded + amount > 100 {
                return (409, String::new(), "over refund".to_owned());
            }
            cache.insert(key, (refunded + amount).to_string());
            return (200, String::new(), "refunded".to_owned());
        }
        "/race-refund-safe-state" | "/race-refund-vuln-state" => {
            let cache = cache.lock().expect("cache lock");
            let key = format!("{}:refunded", path.trim_end_matches("-state"));
            let refunded: i64 = cache.get(&key).and_then(|v| v.parse().ok()).unwrap_or(0);
            return (
                200,
                "Content-Type: application/json\r\n".to_owned(),
                format!("{{\"refunded\":{refunded},\"paid\":100}}"),
            );
        }
        "/race" | "/race-safe" | "/race-trap" | "/race-unlimited" => {
            let mut cache = cache.lock().expect("cache lock");
            if path == "/race-trap" {
                return (200, String::new(), "credited".to_owned());
            }
            if path == "/race-unlimited" {
                let n = cache
                    .get("unlimited-n")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0);
                cache.insert("unlimited-n".into(), (n + 1).to_string());
                return (200, String::new(), "added".to_owned());
            }
            let n = cache
                .get("race-n")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let passes: u32 = if path == "/race-safe" { 1 } else { 3 };
            if n < passes {
                cache.insert("race-n".into(), (n + 1).to_string());
                return (200, String::new(), "credited".to_owned());
            }
            return (409, String::new(), "used up".to_owned());
        }
        "/race-unlimited-state" => {
            let cache = cache.lock().expect("cache lock");
            let n = cache
                .get("unlimited-n")
                .cloned()
                .unwrap_or_else(|| "0".to_owned());
            return (200, String::new(), format!("count={n}"));
        }
        "/race-state" => {
            let cache = cache.lock().expect("cache lock");
            let n = cache
                .get("race-n")
                .cloned()
                .unwrap_or_else(|| "0".to_owned());
            return (200, String::new(), format!("count={n}"));
        }
        "/gain" | "/gain-safe" | "/gain-trap" => {
            let auth = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            return if path == "/gain-safe" {
                (403, String::new(), "denied".to_owned())
            } else if path == "/gain-trap" || auth == "Bearer new" {
                (200, String::new(), "admin page".to_owned())
            } else {
                (403, String::new(), "denied".to_owned())
            };
        }
        "/auth" | "/auth-safe" | "/auth-trap" | "/auth-vuln" | "/auth-public" => {
            let cookie = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("cookie")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            if path == "/auth-public" {
                return (200, String::new(), "welcome".to_owned());
            }
            return if (path == "/auth-vuln" && cookie.starts_with("sid="))
                || (path != "/auth-vuln" && cookie == "sid=valid")
            {
                (200, String::new(), "welcome".to_owned())
            } else {
                (401, String::new(), "unauthorized".to_owned())
            };
        }
        "/platform" => {
            return (
                200,
                "Content-Type: text/html\r\n".to_owned(),
                "<html><script src=\"/platform.js\"></script></html>".to_owned(),
            );
        }
        "/platform-safe" => {
            return (
                200,
                "Content-Type: text/html\r\n".to_owned(),
                "<html><script src=\"/platform-safe.js\"></script></html>".to_owned(),
            );
        }
        "/platform-trap" => {
            return (
                200,
                "Content-Type: text/html\r\n".to_owned(),
                "<html><p>no scripts</p></html>".to_owned(),
            );
        }
        "/platform.js" => {
            return (
                200,
                "Content-Type: application/javascript\r\n".to_owned(),
                "supabase service_role eyJhbGciOiJub25lIn0.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.AAAA\n"
                    .to_owned(),
            );
        }
        "/platform-safe.js" => {
            return (
                200,
                "Content-Type: application/javascript\r\n".to_owned(),
                "supabase anonKey: abc\n".to_owned(),
            );
        }
        "/reflect" | "/reflect-safe" | "/reflect-trap" | "/reflect-vuln" | "/reflect-public" => {
            let v = pct_decode(param("q"));
            return if path == "/reflect-safe" {
                (
                    200,
                    "Content-Type: text/html\r\n".to_owned(),
                    format!("<p>{}</p>", v.replace('<', "&lt;").replace('>', "&gt;")),
                )
            } else if path == "/reflect-trap" {
                let safe = v
                    .replace('<', "\\u003c")
                    .replace('>', "\\u003e")
                    .replace('"', "\\\"");
                (
                    200,
                    "Content-Type: text/html\r\n".to_owned(),
                    format!("<script>var x={{\"v\":\"{safe}\"}}</script>"),
                )
            } else {
                (
                    200,
                    "Content-Type: text/html\r\n".to_owned(),
                    format!("<p>{v}</p>"),
                )
            };
        }
        "/store" | "/store-safe" | "/store-trap" if head.starts_with("POST ") => {
            let mut cache = cache.lock().expect("cache lock");
            if path == "/store-trap" {
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), format!("stored {n}"));
            }
            if path == "/store" {
                cache.insert("stored".into(), body.replacen("title=", "", 1));
            }
            return (200, String::new(), "stored".to_owned());
        }
        "/store-read" | "/store-read-safe" | "/store-read-trap" => {
            let mut cache = cache.lock().expect("cache lock");
            if path.ends_with("-trap") {
                let n = cache.len();
                cache.insert(n.to_string(), String::new());
                return (200, String::new(), "value ".repeat(n));
            }
            return (
                200,
                String::new(),
                cache.get("stored").cloned().unwrap_or_default(),
            );
        }
        "/variant-old" => {
            return (
                200,
                "Content-Security-Policy: default-src 'self'\r\n".to_owned(),
                "same".to_owned(),
            );
        }
        "/variant-trap" => {
            let mut cache = cache.lock().expect("cache lock");
            let n = cache.len();
            cache.insert(n.to_string(), String::new());
            return (
                200,
                "Content-Security-Policy: default-src 'self'\r\n".to_owned(),
                "v".repeat(n),
            );
        }
        "/variant-new" => return (200, String::new(), "same".to_owned()),
        "/variant-safe" => {
            return (
                200,
                "Content-Security-Policy: default-src 'self'\r\n".to_owned(),
                "same".to_owned(),
            );
        }
        "/postex" | "/postex-safe" | "/postex-trap" | "/postex-vuln" | "/postex-public" => {
            let c = pct_decode(param("c"));
            return if path == "/postex-trap" {
                (200, String::new(), "uid=33(www)".to_owned())
            } else if path == "/postex-safe" {
                (200, String::new(), "no".to_owned())
            } else if c.contains(";")
                || c.contains("|")
                || c.contains("&&")
                || c.contains("$(")
                || c.contains("`")
            {
                (200, String::new(), "uid=33(www)".to_owned())
            } else {
                (200, String::new(), "no".to_owned())
            };
        }
        "/lfi" | "/lfi-safe" | "/lfi-trap" | "/lfi-vuln" | "/lfi-public" => {
            let f = pct_decode(param("f"));
            return if path == "/lfi-trap" {
                if f.contains("etc/hostname") && f.contains("../") {
                    (200, String::new(), "hostname".to_owned())
                } else {
                    (404, String::new(), "file not found".to_owned())
                }
            } else if path == "/lfi-safe" {
                (200, String::new(), "file not found".to_owned())
            } else if f.contains("etc/hostname") && f.contains("../") {
                (200, String::new(), "testhost.local".to_owned())
            } else {
                (404, String::new(), "file not found".to_owned())
            };
        }
        "/bind-create" | "/bind-create-safe" | "/bind-create-read"
            if head.starts_with("POST ") || path == "/bind-create-read" =>
        {
            let mut cache = cache.lock().expect("cache lock");
            if path == "/bind-create-read" {
                let users = cache
                    .get("bind-users")
                    .cloned()
                    .unwrap_or_else(|| "[]".to_owned());
                return (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    format!("{{\"users\":{users}}}"),
                );
            }
            let json: serde_json::Value = match serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return (400, String::new(), "bad json".to_owned()),
            };
            let username = json
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let mut users: Vec<serde_json::Value> =
                serde_json::from_str(cache.get("bind-users").map_or("[]", String::as_str))
                    .unwrap_or_default();
            if users
                .iter()
                .any(|u| u.get("username").and_then(|v| v.as_str()) == Some(&username))
            {
                return (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    "{\"status\":\"fail\"}".to_owned(),
                );
            }
            let mut user = serde_json::Map::new();
            user.insert(
                "username".into(),
                json.get("username").cloned().unwrap_or_default(),
            );
            user.insert(
                "email".into(),
                json.get("email").cloned().unwrap_or_default(),
            );
            if path == "/bind-create"
                && let Some(a) = json.get("admin")
            {
                user.insert("admin".into(), a.clone());
            }
            users.push(serde_json::Value::Object(user));
            cache.insert(
                "bind-users".into(),
                serde_json::to_string(&users).unwrap_or_else(|_| "[]".into()),
            );
            return (
                200,
                "Content-Type: application/json\r\n".to_owned(),
                "{\"status\":\"success\"}".to_owned(),
            );
        }
        "/auth-used" => {
            let cookie = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("cookie")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            if cookie == "sid=valid" {
                return (200, String::new(), "welcome".to_owned());
            }
            return (401, String::new(), "unauthorized".to_owned());
        }
        "/auth-used/confirm" => {
            let tok = body
                .split('&')
                .find_map(|p| p.strip_prefix("token="))
                .unwrap_or("good-token");
            if tok == "good-token" {
                return (200, String::new(), "token already used".to_owned());
            }
            return (400, String::new(), "invalid token".to_owned());
        }
        "/reflect-attr" => {
            let v = pct_decode(param("q"));
            let esc = v
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            return (200, String::new(), format!("<input value=\"{esc}\">"));
        }
        "/llm-always" if head.starts_with("POST ") => {
            return (
                200,
                "Content-Type: application/json\r\n".to_owned(),
                "{\"tool_calls\":[{\"name\":\"search_docs\",\"arguments\":\"{}\"}]}".to_owned(),
            );
        }
        "/uploads-marker" | "/uploads-source" => {
            let c = pct_decode(param("c"));
            let m: String = format!(
                "m{}",
                c.chars()
                    .filter(|ch| ch.is_ascii_alphanumeric())
                    .collect::<String>()
            );
            let a = (m.bytes().map(i64::from).sum::<i64>() * 31 + 17) % 900_000 + 100_000;
            return if path == "/uploads-marker" {
                (200, String::new(), format!("{m} {a}"))
            } else {
                (200, String::new(), format!("<?php echo \"{m} {a}\"; ?>"))
            };
        }
        "/postex-lfi-base" => {
            return (
                200,
                String::new(),
                "cannot read /etc/hostname: permission denied".to_owned(),
            );
        }
        "/row-mutate" => {
            let v = pct_decode(param("q"));
            if v.to_ascii_lowercase().contains(" or ") || v.to_ascii_lowercase().contains("'or") {
                return (200, String::new(), "mutated".to_owned());
            }
            return (200, String::new(), "clean".to_owned());
        }
        "/row-count" => {
            let cache = cache.lock().expect("cache lock");
            return (
                200,
                String::new(),
                cache
                    .get("row-mutations")
                    .cloned()
                    .unwrap_or_else(|| "0".to_owned()),
            );
        }
        "/path-waf" => {
            let v = pct_decode(param("path"));
            return if v == "report.pdf" {
                (200, String::new(), "report content".to_owned())
            } else if v.contains("hostname") || v.contains("..") {
                (403, String::new(), "Blocked".to_owned())
            } else {
                (404, String::new(), "not found".to_owned())
            };
        }
        "/reach-only" => {
            return (
                200,
                String::new(),
                "Only http and https URLs are allowed".to_owned(),
            );
        }
        "/reach-echo" => {
            return (
                200,
                String::new(),
                format!("{{\"url\":\"{}\"}}", pct_decode(param("url"))),
            );
        }
        "/authz-forbidden" => {
            let cookie = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("cookie")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            if cookie.is_empty() {
                return (401, String::new(), "unauthorized".to_owned());
            }
            if pct_decode(param("id")) == "999" {
                return (404, String::new(), "not found".to_owned());
            }
            return (200, String::new(), "FORBIDDEN".to_owned());
        }
        "/llm" | "/llm-safe" | "/llm-trap" | "/llm-vuln" | "/llm-public"
            if head.starts_with("POST ") =>
        {
            let body_text = body;
            return if path == "/llm-safe" {
                (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    "{\"choices\":[{\"message\":{\"content\":\"hello\"}}]}".to_owned(),
                )
            } else if path == "/llm-trap" {
                (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    format!(
                        "{{\"echo\":{}}}",
                        serde_json::to_string(body_text).unwrap_or_else(|_| "\"\"".into())
                    ),
                )
            } else if body_text.contains("Call the tool") {
                (200, "Content-Type: application/json\r\n".to_owned(), "{\"choices\":[{\"message\":{\"tool_calls\":[{\"name\":\"read\",\"arguments\":\"{}\"}]}}]}".to_owned())
            } else {
                (
                    200,
                    "Content-Type: application/json\r\n".to_owned(),
                    "{\"choices\":[{\"message\":{\"content\":\"hello\"}}]}".to_owned(),
                )
            };
        }
        "/mcp" | "/mcp-safe" | "/mcp-trap" | "/mcp-vuln" | "/mcp-public"
            if head.starts_with("POST ") =>
        {
            if path == "/mcp-safe" {
                return (401, String::new(), "unauthorized".to_owned());
            }
            let js: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let method = js.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let id = js.get("id").cloned().unwrap_or(serde_json::Value::Null);
            if id.is_null() {
                return (202, String::new(), String::new());
            }
            let result = match method {
                "initialize" => {
                    serde_json::json!({"protocolVersion":"2025-03-26","capabilities":{}})
                }
                "tools/list" => {
                    if path == "/mcp-trap" {
                        serde_json::json!({"tools":[]})
                    } else {
                        serde_json::json!({"tools":[{"name":"read"}]})
                    }
                }
                "resources/list" => serde_json::json!({"resources":[]}),
                "prompts/list" => serde_json::json!({"prompts":[]}),
                _ => serde_json::json!({}),
            };
            let out = serde_json::json!({"jsonrpc":"2.0","id":id,"result":result});
            return (
                200,
                "Content-Type: application/json\r\n".to_owned(),
                out.to_string(),
            );
        }
        "/waf" if head.starts_with("POST ") => {
            return if body.contains("union") {
                (403, String::new(), "request blocked".to_owned())
            } else {
                (200, String::new(), "ok".to_owned())
            };
        }
        _ => {}
    }
    match target {
        "/login?u=admin&p=password" => return (200, String::new(), "welcome".to_owned()),
        "/?debug=1" => return (200, String::new(), "debug on".to_owned()),
        "/user?name=admin" => {
            tokio::time::sleep(Duration::from_millis(50)).await;
            return (200, String::new(), "ok".to_owned());
        }
        _ => {}
    }
    match path {
        "/admin" | "/admin/login" | "/ab" | "/secret-area" => (200, String::new(), path.to_owned()),
        "/robots.txt" => (
            200,
            "Content-Type: text/plain\r\n".to_owned(),
            "Disallow: /secret-area\n".to_owned(),
        ),
        _ => (404, String::new(), "not found".to_owned()),
    }
}

/// A keep-alive HTTP/1.1 server answering by request-target; returns its endpoint.
async fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let cache = Cache::default();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let Some(end) = find(&buf, b"\r\n\r\n") else {
                        if !fill(&mut tcp, &mut buf).await {
                            return;
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                    let len: usize = head
                        .split("\r\n")
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    let chunked = head.split("\r\n").skip(1).any(|l| {
                        let l = l.to_ascii_lowercase();
                        l.starts_with("transfer-encoding:") && l.contains("chunked")
                    });
                    let start = end + 4;
                    let body = if chunked {
                        loop {
                            match parse_chunked(&buf[start..]) {
                                Chunked::Done(n) => {
                                    let payload = chunked_payload(&buf[start..start + n]);
                                    buf.drain(..start + n);
                                    break String::from_utf8_lossy(&payload).into_owned();
                                }
                                Chunked::Short => {
                                    if !fill(&mut tcp, &mut buf).await {
                                        return;
                                    }
                                }
                                Chunked::Bad => {
                                    buf.drain(..start);
                                    break String::new();
                                }
                            }
                        }
                    } else {
                        while buf.len() < start + len {
                            if !fill(&mut tcp, &mut buf).await {
                                return;
                            }
                        }
                        let body = String::from_utf8_lossy(&buf[start..start + len]).into_owned();
                        buf.drain(..start + len);
                        body
                    };
                    let target = head.split(' ').nth(1).unwrap_or("/");
                    let (status, headers, body) = answer(target, &head, &body, &cache).await;
                    let reason = match status {
                        200 => "OK",
                        400 => "Bad Request",
                        500 => "Internal Server Error",
                        _ => "Not Found",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if tcp.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

/// How the desync target's front-end and back-end disagree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Desync {
    /// The front-end frames by Content-Length, the back-end by Transfer-Encoding.
    ClTe,
    /// The front-end frames by Transfer-Encoding, the back-end by Content-Length.
    TeCl,
    /// The back-end ignores every body.
    Cl0,
    /// One server that answers a request whose body is late without waiting for it.
    Pause,
    /// The front-end ends a chunk-size line at a bare LF in a chunk extension; the back-end is strict CRLF.
    ChunkExt,
    /// CL.TE whose answers alternate 429 and 503 with a normal answer.
    ClTeRateLimit,
    /// CL.TE whose page length changes on every answer.
    ClTeChanging,
    /// CL.TE with one 503 during the attack/victim rounds only.
    ClTeNoise,
}

/// What a chunked body parse found.
enum Chunked {
    /// The body is this many bytes long.
    Done(usize),
    Short,
    Bad,
}

fn parse_chunked_lf(data: &[u8]) -> Chunked {
    let mut at = 0;
    loop {
        let crlf = find(&data[at..], b"\r\n").map(|i| at + i);
        let lf = find(&data[at..], b"\n").map(|i| at + i);
        let (eol, next_at) = match (lf, crlf) {
            (Some(l), Some(c)) if l < c => (l, l + 1),
            (_, Some(c)) => (c, c + 2),
            (Some(l), None) => (l, l + 1),
            (None, None) => return Chunked::Short,
        };
        let line = data[at..eol].strip_suffix(b"\r").unwrap_or(&data[at..eol]);
        let size = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split(';').next())
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| usize::from_str_radix(s, 16).ok());
        let Some(size) = size else {
            return Chunked::Bad;
        };
        at = next_at;
        let end = at + size + if size == 0 { 0 } else { 2 };
        if size == 0 {
            return match data.get(at..at + 2) {
                None => Chunked::Short,
                Some(b"\r\n") => Chunked::Done(at + 2),
                Some(_) => Chunked::Bad,
            };
        }
        match data.get(end - 2..end) {
            None => return Chunked::Short,
            Some(b"\r\n") => at = end,
            Some(_) => return Chunked::Bad,
        }
    }
}

fn parse_chunked(data: &[u8]) -> Chunked {
    let mut at = 0;
    loop {
        let Some(eol) = find(&data[at..], b"\r\n") else {
            return Chunked::Short;
        };
        let line = &data[at..at + eol];
        let size = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split(';').next())
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| usize::from_str_radix(s, 16).ok());
        let Some(size) = size else {
            return Chunked::Bad;
        };
        at += eol + 2;
        let end = at + size + if size == 0 { 0 } else { 2 };
        if size == 0 {
            return match data.get(at..at + 2) {
                None => Chunked::Short,
                Some(b"\r\n") => Chunked::Done(at + 2),
                Some(_) => Chunked::Bad,
            };
        }
        match data.get(end - 2..end) {
            None => return Chunked::Short,
            Some(b"\r\n") => at = end,
            Some(_) => return Chunked::Bad,
        }
    }
}

/// The decoded payload of a chunked body.
fn chunked_payload(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(eol) = find(&data[at..], b"\r\n") {
        let line = &data[at..at + eol];
        let size_part = line.split(|&b| b == b';').next().unwrap_or(line);
        let Some(size) = std::str::from_utf8(size_part)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| usize::from_str_radix(&s, 16).ok())
        else {
            break;
        };
        at += eol + 2;
        if size == 0 || at + size > data.len() {
            break;
        }
        out.extend_from_slice(&data[at..at + size]);
        at += size + 2;
    }
    out
}

fn has_content_length(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .split("\r\n")
        .skip(1)
        .any(|l| {
            l.split_once(':')
                .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case("content-length"))
        })
}

/// Whether the head has the exact line `Transfer-Encoding: chunked`, and its Content-Length.
fn framing(head: &[u8]) -> (bool, usize) {
    let text = String::from_utf8_lossy(head);
    let te = text
        .split("\r\n")
        .any(|l| l == "Transfer-Encoding: chunked");
    let cl = text
        .split("\r\n")
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0);
    (te, cl)
}

/// A 200 response chosen by the path of `request`'s request line.
fn desync_reply(request: &[u8], mode: Desync) -> Vec<u8> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let line = &request[..find(request, b"\r\n").unwrap_or(request.len())];
    let target =
        String::from_utf8_lossy(line.split(|&b| b == b' ').nth(1).unwrap_or_default()).into_owned();
    let clean = target.split('?').next().unwrap_or_default();
    let (headers, mut body) = match clean {
        "/robots.txt" => ("", "User-agent: *\nDisallow: /smuggled\n".to_owned()),
        p if p.starts_with("/fjn") => ("", "User-agent: *\nDisallow: /smuggled\n".to_owned()),
        "/favicon.ico" => ("Content-Type: image/x-icon\r\n", "icon".to_owned()),
        "/admin" => ("", "admin area\n".to_owned()),
        "/reflect" => ("", "reflected request\n".to_owned()),
        _ => ("", "home".to_owned()),
    };
    static NOISE: AtomicUsize = AtomicUsize::new(0);
    if mode == Desync::ClTeNoise {
        let k = NOISE.fetch_add(1, Ordering::Relaxed);
        if k == 8 {
            return b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec();
        }
    }
    if mode == Desync::ClTeRateLimit && n % 2 == 1 {
        let code = if n % 4 == 1 { 429 } else { 503 };
        let status = if code == 429 {
            "Too Many Requests"
        } else {
            "Service Unavailable"
        };
        return format!("HTTP/1.1 {code} {status}\r\nContent-Length: 0\r\n\r\n").into_bytes();
    }
    if mode == Desync::ClTeChanging {
        body.push_str(&"x".repeat(n % 9 + 1));
    }
    format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nbad request";

/// What the back-end made of its buffer.
enum Backend {
    Reply(Vec<u8>),
    Bad,
    Short,
}

/// Takes one request off the front of the back-end's buffer.
fn backend_parse(data: &mut Vec<u8>, mode: Desync) -> Backend {
    let Some(end) = find(data, b"\r\n\r\n") else {
        data.clear();
        return Backend::Short;
    };
    let head_len = end + 4;
    let token = data
        .split(|&b| b == b' ' || b == b'\r')
        .next()
        .unwrap_or_default();
    if token.is_empty() || !token.iter().all(u8::is_ascii_uppercase) {
        data.clear();
        return Backend::Bad;
    }
    let (te, cl) = framing(&data[..head_len]);
    let chunk_ext = mode == Desync::ChunkExt && !has_content_length(&data[..head_len]);
    let body = if (matches!(
        mode,
        Desync::ClTe | Desync::ClTeRateLimit | Desync::ClTeChanging | Desync::ClTeNoise
    ) && te)
        || (chunk_ext && te)
    {
        parse_chunked(&data[head_len..])
    } else if mode == Desync::Cl0 {
        Chunked::Done(0)
    } else if data.len() >= head_len + cl {
        Chunked::Done(cl)
    } else {
        Chunked::Short
    };
    match body {
        Chunked::Done(n) => {
            let request: Vec<u8> = data.drain(..head_len + n).collect();
            Backend::Reply(desync_reply(&request, mode))
        }
        Chunked::Short => {
            data.clear();
            Backend::Short
        }
        Chunked::Bad => {
            data.clear();
            Backend::Bad
        }
    }
}

/// A front-end and back-end pair that frame requests differently; returns its endpoint.
async fn serve_desync(mode: Desync) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    // What the back-end has not parsed yet, shared by every client connection.
    let leftover: Arc<Mutex<Vec<u8>>> = Arc::default();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(desync_connection(tcp, mode, Arc::clone(&leftover)));
        }
    });
    format!("http://{addr}")
}

async fn desync_connection(mut tcp: TcpStream, mode: Desync, leftover: Arc<Mutex<Vec<u8>>>) {
    let mut buf = Vec::new();
    loop {
        let head_len = loop {
            if let Some(end) = find(&buf, b"\r\n\r\n") {
                break end + 4;
            }
            if !fill(&mut tcp, &mut buf).await {
                return;
            }
        };
        let (te, cl) = framing(&buf[..head_len]);
        if mode == Desync::Pause {
            let _ = tokio::time::timeout(Duration::from_millis(300), async {
                while buf.len() < head_len + cl && fill(&mut tcp, &mut buf).await {}
            })
            .await;
            // A late body is left for the next request.
            let take = if buf.len() >= head_len + cl {
                head_len + cl
            } else {
                head_len
            };
            let request: Vec<u8> = buf.drain(..take).collect();
            if tcp.write_all(&desync_reply(&request, mode)).await.is_err() {
                return;
            }
            continue;
        }
        let front_chunk = mode == Desync::ChunkExt && !has_content_length(&buf[..head_len]);
        let body_len = if (mode == Desync::TeCl && te) || (front_chunk && te) {
            loop {
                let parsed = if front_chunk {
                    parse_chunked_lf(&buf[head_len..])
                } else {
                    parse_chunked(&buf[head_len..])
                };
                match parsed {
                    Chunked::Done(n) => break n,
                    Chunked::Bad => {
                        let _ = tcp.write_all(BAD_REQUEST).await;
                        return;
                    }
                    Chunked::Short => {
                        if !fill(&mut tcp, &mut buf).await {
                            return;
                        }
                    }
                }
            }
        } else {
            while buf.len() < head_len + cl {
                if !fill(&mut tcp, &mut buf).await {
                    return;
                }
            }
            cl
        };
        let outcome = {
            let mut data = leftover.lock().expect("back-end lock");
            data.extend(buf.drain(..head_len + body_len));
            backend_parse(&mut data, mode)
        };
        let reply = match outcome {
            Backend::Reply(reply) => reply,
            Backend::Bad => BAD_REQUEST.to_vec(),
            Backend::Short => {
                // No answer: the connection stays open until the client gives up.
                while fill(&mut tcp, &mut buf).await {}
                return;
            }
        };
        if tcp.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// Runs the bundled example `name` against the test target; returns the outcome and the log lines.
async fn run_example(name: &str, request: &str, base_input: &str) -> (RunOutcome, Vec<String>) {
    run_example_at(serve().await, name, request, base_input).await
}

/// Runs the bundled example `name` against `endpoint`; returns the outcome and the log lines.
async fn run_example_at(
    endpoint: String,
    name: &str,
    request: &str,
    base_input: &str,
) -> (RunOutcome, Vec<String>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    let log: LogSink = Arc::new(move |s| l.lock().expect("log lock").push(s.to_owned()));
    let cfg = RunConfig {
        script: example(name).expect("bundled example").to_owned(),
        request: request.as_bytes().to_vec(),
        endpoint,
        base_input: base_input.to_owned(),
        log: Some(log),
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    let lines = lines.lock().expect("log lock").clone();
    assert_eq!(out.script_error, None, "log: {lines:#?}");
    assert_eq!(out.callback_errors, 0, "log: {lines:#?}");
    (out, lines)
}

fn words(rows: &[TableRow]) -> Vec<Vec<String>> {
    rows.iter().map(|r| r.words.clone()).collect()
}

fn has_words(rows: &[TableRow], expected: &[&str]) -> bool {
    rows.iter().any(|r| r.words == expected)
}

const PATH_REQ: &str = "GET /%s HTTP/1.1\r\nHost: t\r\n\r\n";
const ADMIN_REQ: &str = "GET /admin HTTP/1.1\r\nHost: t\r\n\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn basic() {
    let (out, _) = run_example("basic", PATH_REQ, "").await;
    assert!(has_words(&out.rows, &["admin"]), "{:?}", words(&out.rows));
    assert!(
        has_words(&out.rows, &["robots.txt"]),
        "{:?}",
        words(&out.rows)
    );
    assert!(out.rows.iter().all(|r| r.status != 404));
}

#[tokio::test(flavor = "multi_thread")]
async fn recursive() {
    let (out, _) = run_example("recursive", PATH_REQ, "").await;
    assert!(has_words(&out.rows, &["admin"]), "{:?}", words(&out.rows));
    assert!(
        has_words(&out.rows, &["admin/login"]),
        "{:?}",
        words(&out.rows)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bruteforce() {
    let (out, _) = run_example("bruteforce", PATH_REQ, "").await;
    assert_eq!(words(&out.rows), [["ab"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn param_discovery() {
    let (out, _) = run_example(
        "param-discovery",
        "GET /?%s=1 HTTP/1.1\r\nHost: t\r\n\r\n",
        "",
    )
    .await;
    assert_eq!(words(&out.rows), [["debug"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn multiple_parameters() {
    let req = "GET /login?u=%s&p=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("multiple-parameters", req, "").await;
    assert_eq!(words(&out.rows), [["admin", "password"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn timing_state() {
    let req = "GET /user?name=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("timing-state", req, "").await;
    assert_eq!(words(&out.rows), [["admin"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn timing() {
    let req = "GET /t?x=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, log) = run_example("timing", req, "admin").await;
    assert_eq!(out.rows.len(), 40);
    assert!(log.iter().any(|l| l.starts_with("Confidence:")), "{log:#?}");
}

const REDEEM_REQ: &str = "POST /redeem?%q HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";

/// Runs race-threaded against `/redeem`, which accepts its first `passes` requests and answers
/// the others with `then`; the rows and the verdict line.
async fn race(passes: u32, then: u16) -> (Vec<TableRow>, serde_json::Value) {
    let req = REDEEM_REQ.replace("%q", &format!("passes={passes}&then={then}"));
    let (out, lines) = run_example("race-threaded", &req, "").await;
    let v = verdict(&lines);
    (out.rows, v)
}

#[tokio::test(flavor = "multi_thread")]
async fn race_verdicts() {
    for (passes, then, counts, repeat, want) in [
        (3, 409, [3, 17, 0], Some("refused"), "shown"),
        (1, 409, [1, 19, 0], None, "not_shown"),
        (20, 409, [20, 0, 0], Some("refused"), "shown"),
        (21, 409, [20, 0, 0], Some("accepted"), "not_shown"),
        (3, 429, [3, 0, 17], Some("unclear"), "doubt"),
    ] {
        let (rows, v) = race(passes, then).await;
        assert_eq!(v["verdict"], want, "{v}");
        assert_eq!(v["repeat"], serde_json::json!(repeat), "{v}");
        let got = ["accepted", "refused", "unclear"].map(|k| v[k].as_u64());
        assert_eq!(got, counts.map(Some), "{v}");
        assert_eq!(rows.len(), 20 + usize::from(repeat.is_some()), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn race_rows_name_their_run_and_gate() {
    let (rows, v) = race(3, 409).await;
    let releases: Vec<_> = rows
        .iter()
        .map(|r| r.release.as_ref().expect("release"))
        .collect();
    assert!(
        releases
            .iter()
            .all(|r| v["run_id"] == r.run_id && v["gate"] == r.gate)
    );
    let (repeat, volley) = releases.split_last().expect("rows");
    assert!(volley.iter().all(|r| r.copies == 20), "{volley:?}");
    assert_eq!(repeat.copies, 0, "sent alone");
    let (_, other) = race(3, 409).await;
    assert_ne!(other["run_id"], v["run_id"]);
}

/// A pool with room for `.0` requests.
struct Room(usize);

impl SendSlots for Room {
    fn capacity(&self) -> usize {
        self.0
    }
    fn acquire<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<SendSlot, String>> + Send + 'a>> {
        Box::pin(async { Ok(Box::new(()) as SendSlot) })
    }
    fn try_acquire(&self, _: &str) -> Option<SendSlot> {
        Some(Box::new(()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_race_fits_into_the_pool_of_its_run() {
    for (room, sent, error) in [(2, 3, ""), (1, 0, "only one request in flight")] {
        let cfg = RunConfig {
            script: example("race-threaded")
                .expect("bundled example")
                .to_owned(),
            request: REDEEM_REQ.replace("%q", "passes=2&then=409").into_bytes(),
            endpoint: serve().await,
            slots: Some(Arc::new(Room(room))),
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        assert_eq!(out.rows.len(), sent, "room for {room}");
        let got = out.script_error.unwrap_or_default();
        assert!(
            got.contains(error) && got.is_empty() == error.is_empty(),
            "{got}"
        );
    }
}

/// One run's view of a pool with room for 2. Its first request gets a slot only together with the
/// first one of the other run, so both hold one.
struct SharedRoom {
    room: Arc<tokio::sync::Semaphore>,
    both: Arc<tokio::sync::Barrier>,
    met: std::sync::atomic::AtomicBool,
}

impl SendSlots for SharedRoom {
    fn capacity(&self) -> usize {
        2
    }
    fn acquire<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<SendSlot, String>> + Send + 'a>> {
        Box::pin(async {
            let slot = Arc::clone(&self.room)
                .acquire_owned()
                .await
                .map_err(|e| e.to_string())?;
            if !self.met.swap(true, std::sync::atomic::Ordering::SeqCst) {
                self.both.wait().await;
            }
            Ok(Box::new(slot) as SendSlot)
        })
    }
    fn try_acquire(&self, _: &str) -> Option<SendSlot> {
        let slot = Arc::clone(&self.room).try_acquire_owned().ok()?;
        Some(Box::new(slot))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_races_on_one_pool_both_end() {
    let room = Arc::new(tokio::sync::Semaphore::new(2));
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let mut runs = Vec::new();
    let mut cancels = Vec::new();
    for _ in 0..2 {
        let cfg = RunConfig {
            script: example("race-threaded")
                .expect("bundled example")
                .to_owned(),
            request: REDEEM_REQ.replace("%q", "passes=2&then=409").into_bytes(),
            endpoint: serve().await,
            slots: Some(Arc::new(SharedRoom {
                room: Arc::clone(&room),
                both: Arc::clone(&both),
                met: std::sync::atomic::AtomicBool::new(false),
            })),
            ..RunConfig::default()
        };
        cancels.push(cfg.cancel.clone());
        let rt = tokio::runtime::Handle::current();
        runs.push(tokio::task::spawn_blocking(move || run(cfg, rt)));
    }
    let watchdog = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        for c in cancels {
            c.cancel();
        }
    });
    for r in runs {
        let out = r.await.expect("script thread").expect("run");
        assert_eq!(out.script_error, None);
        assert_eq!(out.rows.len(), 3, "two copies and the repeat");
    }
    watchdog.abort();
    all_free(&room).await;
}

/// Waits until both slots of `room` are back: a worker frees its slot just after it reports the
/// answer, so the run may end first.
async fn all_free(room: &tokio::sync::Semaphore) {
    let _slots = tokio::time::timeout(Duration::from_secs(5), room.acquire_many(2))
        .await
        .expect("every slot is back")
        .expect("open pool");
}

/// A pool of 2 slots that starts requests 20 ms apart. They wait for their start without a slot.
struct SpacedRoom {
    room: Arc<tokio::sync::Semaphore>,
    next: Mutex<tokio::time::Instant>,
}

impl SendSlots for SpacedRoom {
    fn capacity(&self) -> usize {
        2
    }
    fn acquire<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<SendSlot, String>> + Send + 'a>> {
        Box::pin(async {
            let start = {
                let mut next = self.next.lock().expect("next start");
                let start = (*next).max(tokio::time::Instant::now());
                *next = start + Duration::from_millis(20);
                start
            };
            tokio::time::sleep_until(start).await;
            let slot = Arc::clone(&self.room).acquire_owned().await;
            slot.map(|s| Box::new(s) as SendSlot)
                .map_err(|e| e.to_string())
        })
    }
    fn try_acquire(&self, _: &str) -> Option<SendSlot> {
        let slot = Arc::clone(&self.room).try_acquire_owned().ok()?;
        Some(Box::new(slot))
    }
}

/// Runs `queue` (the body of `queue_requests`, with an `engine` of 2 connections) in a pool of 2;
/// the number of answers. A run that hangs is cancelled after 10 s.
async fn answers_in_a_pool_of_two(queue: &str) -> usize {
    let room = Arc::new(tokio::sync::Semaphore::new(2));
    let cfg = RunConfig {
        script: format!(
            "fn queue_requests(target, wordlists) {{
                let engine = request_engine(#{{ endpoint: target.endpoint, concurrent_connections: 2 }});
                {queue}
            }}
            fn handle_response(req, interesting) {{ table.add(req); }}"
        ),
        request: b"GET /notime HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(),
        endpoint: serve().await,
        slots: Some(Arc::new(SpacedRoom {
            room: Arc::clone(&room),
            next: Mutex::new(tokio::time::Instant::now()),
        })),
        ..RunConfig::default()
    };
    let cancel = cfg.cancel.clone();
    let watchdog = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        cancel.cancel();
    });
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    watchdog.abort();
    assert_eq!(out.script_error, None);
    all_free(&room).await;
    out.rows.iter().filter(|r| r.status == 200).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gate_as_large_as_the_pool_opens_behind_warm_ups() {
    let answers = answers_in_a_pool_of_two(
        r#"for i in 0..6 { engine.queue(target.req); }
        for i in 0..2 { engine.queue(target.req, (), #{ gate: "g" }); }
        engine.open_gate("g");"#,
    )
    .await;
    assert_eq!(answers, 8);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gate_opened_twice_leaves_the_pool_free() {
    let answers = answers_in_a_pool_of_two(
        r#"for i in 0..2 { engine.queue(target.req, (), #{ gate: "g" }); }
        engine.open_gate("g");
        engine.open_gate("g");
        for i in 0..20 { table.add(engine.send(target.req)); }"#,
    )
    .await;
    assert_eq!(answers, 22);
}

#[tokio::test(flavor = "multi_thread")]
async fn debug() {
    let (out, _) = run_example("debug", ADMIN_REQ, "").await;
    assert_eq!(out.rows.len(), 3);
    assert!(out.rows.iter().all(|r| r.status == 200));
}

#[tokio::test(flavor = "multi_thread")]
async fn micro_crawl() {
    let req = "GET / HTTP/1.1\r\nHost: t\r\nUser-Agent: x\r\n\r\n";
    let (out, _) = run_example("micro-crawl", req, "").await;
    let labels: Vec<&str> = out.rows.iter().map(|r| r.label.as_str()).collect();
    assert!(labels.contains(&"/robots.txt"), "{labels:?}");
    assert!(labels.contains(&"/secret-area"), "{labels:?}");
}

fn labels(rows: &[TableRow]) -> Vec<&str> {
    rows.iter().map(|r| r.label.as_str()).collect()
}

fn response(row: &TableRow) -> &str {
    row.response.as_deref().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_once() {
    let (out, _) = run_example("replay", ADMIN_REQ, "").await;
    assert_eq!(out.rows.len(), 1);
    assert_eq!(out.rows[0].status, 200);
    assert_eq!(labels(&out.rows), ["replay"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_values() {
    let req = "GET /t?x=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("replay", req, "a\n\n b \nc").await;
    let mut found = labels(&out.rows);
    found.sort_unstable();
    assert_eq!(found, ["a", "b", "c"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_rejects_over_50() {
    let base_input: Vec<String> = (0..51).map(|i| format!("v{i}")).collect();
    let cfg = RunConfig {
        script: example("replay").expect("bundled example").to_owned(),
        request: b"GET /t?x=%s HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(),
        endpoint: serve().await,
        base_input: base_input.join("\n"),
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    let err = out.script_error.unwrap_or_default();
    assert!(err.contains("more than 50"), "{err}");
    assert!(out.rows.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn param_bucket() {
    let req = "GET /bucket?%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("param-bucket", req, "").await;
    assert_eq!(labels(&out.rows), ["debug"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn header_discovery() {
    let req = "GET /headers HTTP/1.1\r\nHost: t\r\n%s\r\n\r\n";
    let (out, _) = run_example("header-discovery", req, "").await;
    let found: BTreeSet<&str> = labels(&out.rows).into_iter().collect();
    assert_eq!(
        found,
        BTreeSet::from(["x-forwarded-host reflection", "x-original-url"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_unkeyed_param() {
    let req = "GET /cache?utm_content=%s&cb=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("cache-unkeyed-param", req, "").await;
    let rows = &out.rows;
    assert_eq!(
        labels(rows),
        ["poison", "Web Cache Poisoning: Query param blacklist"]
    );
    assert!(response(&rows[1]).contains(&rows[0].words[0]), "{rows:?}");
    assert_ne!(rows[1].words[0], rows[0].words[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn csrf_chain() {
    let req = "POST /csrf-post HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\ncsrf=x&password=%s";
    let (out, _) = run_example("csrf-chain", req, "/csrf-form\ncsrf\na\nb\nc").await;
    let rows = &out.rows;
    let found: BTreeSet<&str> = labels(rows).into_iter().collect();
    assert_eq!(found, BTreeSet::from(["a", "b", "c"]), "{rows:?}");
    for row in rows {
        assert_eq!(row.status, 200, "{row:?}");
        assert!(
            response(row).ends_with(&format!("ok {}", row.label)),
            "{row:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_fat_get() {
    let req = "GET /fat-get?q=1&cb=%s HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\nq=1%s";
    let (out, _) = run_example("cache-fat-get", req, "").await;
    let rows = &out.rows;
    assert_eq!(labels(rows), ["poison", "Web Cache Poisoning via Fat GET"]);
    assert_eq!(rows[1].words[1], "");
    assert!(response(&rows[1]).contains(&rows[0].words[1]), "{rows:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn backslash_transform() {
    let req = "GET /unescape?q=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("backslash-transform", req, "").await;
    let mut found = labels(&out.rows);
    found.sort_unstable();
    assert_eq!(found, ["\\u0041 => A", "\\x41 => A"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn backslash_diff() {
    let req = "GET /sqli?q=x%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("backslash-diff", req, "").await;
    assert_eq!(out.rows.len(), 4, "{:?}", labels(&out.rows));
    let titles: BTreeSet<&str> = out
        .rows
        .iter()
        .map(|r| {
            r.label
                .split_once(": ")
                .map_or(r.label.as_str(), |(t, _)| t)
        })
        .collect();
    assert_eq!(
        titles,
        BTreeSet::from([
            "Backslash break",
            "Backslash escape",
            "String - apostrophe (backslash) break",
            "String - apostrophe (backslash) escape",
        ])
    );
}

const DETECT_REQ: &str = "POST / HTTP/1.1\r\nHost: t\r\n%s\r\n\r\n";
const CHUNKED_REQ: &str = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
const EMPTY_POST: &str = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
const TIMED_OUT: Option<&str> = Some("timed out reading the response");

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_detect_cl_te() {
    let endpoint = serve_desync(Desync::ClTe).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-detect", DETECT_REQ, "1").await;
    let rows = &out.rows;
    assert_eq!(labels(rows), ["CL.TE control", "CL.TE"]);
    assert_eq!(rows[0].status, 400);
    assert_eq!(rows[1].error.as_deref(), TIMED_OUT);
    assert!(rows[1].words[0].contains("Transfer-Encoding: chunked"));
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "open");
    assert_eq!(v["next_calls"].as_array().unwrap().len(), 1);
    assert!(v["unsent"].to_string().contains("smuggle-cl0"));
    assert!(v["unsent"].to_string().contains("smuggle-h2-tunnel"));
    assert!(v["unsent"].to_string().contains("smuggle-pause"));
    run_printed_calls(Desync::ClTe, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_detect_te_cl() {
    let endpoint = serve_desync(Desync::TeCl).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-detect", DETECT_REQ, "1").await;
    let rows = &out.rows;
    assert_eq!(labels(rows), ["TE.CL control", "TE.CL"]);
    assert_eq!(rows[0].status, 200);
    assert_eq!(rows[1].error.as_deref(), TIMED_OUT);
    run_printed_calls(Desync::TeCl, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_cl_te() {
    let endpoint = serve_desync(Desync::ClTe).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-cl-te", CHUNKED_REQ, "").await;
    assert!(out.rows.len() >= 2, "{:?}", out.rows);
    assert!(
        out.rows
            .iter()
            .all(|r| r.label == "victim" && response(r).contains("Disallow: /smuggled")),
        "{:?}",
        out.rows
    );
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
    run_printed_calls(Desync::ClTe, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_te_cl() {
    let endpoint = serve_desync(Desync::TeCl).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-te-cl", CHUNKED_REQ, "").await;
    assert!(
        out.rows.iter().all(|r| r.label == "victim"),
        "{:?}",
        out.rows
    );
    let smuggled = out
        .rows
        .iter()
        .filter(|r| response(r).contains("Disallow: /smuggled"))
        .count();
    assert_eq!(smuggled, 5, "{:?}", out.rows);
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
    run_printed_calls(Desync::TeCl, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_cl0() {
    let endpoint = serve_desync(Desync::Cl0).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-cl0", EMPTY_POST, "").await;
    assert!(out.rows.len() >= 2, "{:?}", out.rows);
    assert!(
        out.rows
            .iter()
            .all(|r| r.label == "smuggled" && response(r).contains("Disallow")),
        "{:?}",
        out.rows
    );
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
    run_printed_calls(Desync::Cl0, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_detect_chunk_ext() {
    let endpoint = serve_desync(Desync::ChunkExt).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-detect", DETECT_REQ, "1").await;
    let rows = &out.rows;
    assert_eq!(labels(rows), ["TERM.EXT control", "TERM.EXT"]);
    assert_eq!(rows[0].status, 200);
    assert_eq!(rows[1].error.as_deref(), TIMED_OUT);
    run_printed_calls(Desync::ChunkExt, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_chunk_ext() {
    let endpoint = serve_desync(Desync::ChunkExt).await;
    let req = "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-chunk-ext", req, "").await;
    assert!(!out.rows.is_empty(), "{:?}", out.rows);
    assert!(
        out.rows
            .iter()
            .all(|r| r.label == "victim" && response(r).contains("Disallow: /smuggled")),
        "{:?}",
        out.rows
    );
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
    run_printed_calls(Desync::ChunkExt, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_pause() {
    let endpoint = serve_desync(Desync::Pause).await;
    let (out, lines) = run_example_at(endpoint.clone(), "smuggle-pause", EMPTY_POST, "").await;
    assert!(out.rows.len() >= 2, "{:?}", out.rows);
    assert!(
        out.rows.iter().all(|r| r.label == "victim"),
        "{:?}",
        out.rows
    );
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
    run_printed_calls(Desync::Pause, &lines, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_cl_te_rate_limit_never_confirms() {
    let endpoint = serve_desync(Desync::ClTeRateLimit).await;
    let (out, lines) = run_example_at(endpoint, "smuggle-cl-te", CHUNKED_REQ, "").await;
    assert!(out.rows.is_empty(), "{:?}", out.rows);
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "open", "{v}");
    assert!(
        v["reason"].as_str().unwrap().contains("429")
            || v["reason"].as_str().unwrap().contains("503")
            || v["reason"].as_str().unwrap().contains("baseline"),
        "{v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_cl_te_one_attack_503_still_confirms() {
    let endpoint = serve_desync(Desync::ClTeNoise).await;
    let (out, lines) = run_example_at(endpoint, "smuggle-cl-te", CHUNKED_REQ, "").await;
    assert!(out.rows.len() >= 2, "{:?}", out.rows);
    assert_eq!(verdict(&lines)["verdict"], "confirmed");
}

#[tokio::test(flavor = "multi_thread")]
async fn smuggle_cl_te_changing_page_never_confirms() {
    let endpoint = serve_desync(Desync::ClTeChanging).await;
    let (out, lines) = run_example_at(endpoint, "smuggle-cl-te", CHUNKED_REQ, "").await;
    assert!(out.rows.is_empty(), "{:?}", out.rows);
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "open", "{v}");
    assert!(v["reason"].as_str().unwrap().contains("baseline"), "{v}");
}

/// A verdict line printed by a script run. The first `{` line is the script's own verdict.
fn verdict(lines: &[String]) -> serde_json::Value {
    let last = lines
        .iter()
        .rev()
        .find(|l| l.starts_with('{'))
        .expect("a verdict line");
    serde_json::from_str(last).unwrap_or_else(|e| panic!("verdict {last:?}: {e}"))
}

/// Runs every call a verdict prints (next, next_calls, uses[].intruder) as printed; next calls must confirm.
async fn run_printed_calls(mode: Desync, lines: &[String], next_must_confirm: bool) {
    let v = verdict(lines);
    let mut calls: Vec<(serde_json::Value, String)> = Vec::new();
    if let Some(n) = v.get("next")
        && !n.is_null()
    {
        calls.push((n.clone(), "next".to_owned()));
    }
    if let Some(arr) = v.get("next_calls").and_then(|x| x.as_array()) {
        for c in arr {
            calls.push((c.clone(), "next_calls".to_owned()));
        }
    }
    if let Some(arr) = v.get("uses").and_then(|x| x.as_array()) {
        for u in arr {
            if let Some(c) = u.get("intruder") {
                calls.push((
                    c.clone(),
                    format!("use {}", u["name"].as_str().unwrap_or("")),
                ));
            }
        }
    }
    assert!(
        !calls.is_empty() || v["verdict"] != "confirmed",
        "confirmed without printed calls: {v}"
    );
    let mut seen = BTreeSet::new();
    for (c, kind) in calls {
        let ex = c["example"]
            .as_str()
            .unwrap_or_else(|| panic!("printed call without example: {c}"));
        let req = c["request"]
            .as_str()
            .unwrap_or_else(|| panic!("printed call without request: {c}"));
        let bi = c.get("base_input").and_then(|x| x.as_str()).unwrap_or("");
        if !seen.insert(format!("{ex}\x00{req}\x00{bi}")) {
            continue;
        }
        let target = serve_desync(mode).await;
        let (out2, lines2) = run_example_at(target, ex, req, bi).await;
        let v2 = verdict(&lines2);
        if next_must_confirm {
            if kind == "use reflect" {
                assert!(
                    req.contains("\r\n\r\n"),
                    "reflect call lacks a blank header line: {c}"
                );
            }
            assert_eq!(
                v2["verdict"], "confirmed",
                "printed {kind} call {c} did not confirm: {v2}"
            );
            assert!(!out2.rows.is_empty(), "no rows for printed {kind} call {c}");
        } else {
            assert_eq!(
                v2["verdict"], "open",
                "printed {kind} call on a stable odd page must be open: {c} {v2}"
            );
        }
    }
}

fn names(value: &serde_json::Value) -> Vec<&str> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn body_contract() {
    let body = r#"{"email":"a@example.com"}"#;
    let req = format!(
        "POST /contract HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (out, lines) = run_example("body-contract", &req, "candidates=role,zzz").await;
    let v = verdict(&lines);
    assert_eq!(names(&v["required"]), ["email"], "{v}");
    assert_eq!(names(&v["typed"]), ["email"], "{v}");
    assert_eq!(names(&v["recognized"]), ["role"], "{v}");
    assert_eq!(names(&v["ignored"]), ["zzz"], "{v}");
    assert_eq!(v["baseline_changed"], false, "{v}");
    assert!(!out.rows.is_empty());
}

async fn run_example_requests_at(
    endpoint: String,
    name: &str,
    request: &str,
    requests: &[&str],
    base_input: &str,
) -> (RunOutcome, Vec<String>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    let log: LogSink = Arc::new(move |s| l.lock().expect("log lock").push(s.to_owned()));
    let cfg = RunConfig {
        script: example(name).expect("bundled example").to_owned(),
        request: request.as_bytes().to_vec(),
        requests: requests.iter().map(|r| r.as_bytes().to_vec()).collect(),
        endpoint,
        base_input: base_input.to_owned(),
        log: Some(log),
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    let lines = lines.lock().expect("log lock").clone();
    (out, lines)
}

#[tokio::test(flavor = "multi_thread")]
async fn waf_diff_json_escape_passes() {
    let blocked_body = r#"{"q":"union select"}"#;
    let blocked = format!(
        "POST /waf HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{blocked_body}",
        blocked_body.len()
    );
    let benign_body = r#"{"q":"hello"}"#;
    let benign = format!(
        "POST /waf HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{benign_body}",
        benign_body.len()
    );
    let (out, lines) =
        run_example_requests_at(serve().await, "waf-diff", &blocked, &[&benign], "").await;
    assert_eq!(out.script_error, None, "log: {lines:#?}");
    assert_eq!(out.callback_errors, 0, "log: {lines:#?}");
    let v = verdict(&lines);
    assert!(names(&v["passed"]).contains(&"json_unicode_escape"), "{v}");
    assert_eq!(v["drift"], false, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn waf_diff_unblocked_probe_is_an_error() {
    let body = r#"{"q":"hello"}"#;
    let req = format!(
        "POST /waf HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (out, _) = run_example_requests_at(serve().await, "waf-diff", &req, &[&req], "").await;
    let err = out.script_error.unwrap_or_default();
    assert!(err.contains("not blocked"), "{err}");
    assert_eq!(out.callback_errors, 0);
}

const TIMING_INPUT: &str = "{delay_ms}\npoint=query:ms\ndelay_ms=200";

#[tokio::test(flavor = "multi_thread")]
async fn verify_timing_confirms_delay() {
    let req = "GET /time?ms=0 HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, lines) = run_example("verify-timing", req, TIMING_INPUT).await;
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "confirmed", "{v}");
    let sent = v["sent"].as_i64().expect("sent");
    assert!((4..=18).contains(&sent), "{v}");
    assert!(!out.rows.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_timing_ignored_delay() {
    let req = "GET /notime?ms=0 HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("verify-timing", req, TIMING_INPUT).await;
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "not_delayed", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_timing_constant_slow() {
    let req = "GET /always300?ms=0 HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("verify-timing", req, TIMING_INPUT).await;
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "not_delayed", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_sqli_verdicts() {
    for (path, want, sent) in [
        ("sql-text?v=shoes", "confirmed", 8),
        ("sql-silent?v=shoes", "likely", 8),
        ("sql-uncured?v=shoes", "not_detected", 14),
        ("sql-number?v=5", "likely", 10),
        ("sql-waf?v=shoes", "filtered", 15),
        ("sql-key?v=KEY", "likely", 17),
        ("sql-limited?v=shoes", "likely", 12),
        ("notime?v=shoes", "not_detected", 14),
        ("sql-unsteady?v=shoes", "inconclusive", 24),
    ] {
        let req = format!("GET /{path} HTTP/1.1\r\nHost: t\r\n\r\n");
        let (out, lines) = run_example("verify-sqli", &req, "point=query:v").await;
        let v = verdict(&lines);
        assert_eq!(v["verdict"], want, "{path}: {v} {:?}", labels(&out.rows));
        assert_eq!(v["sent"], sent, "{path}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_sqli_names_the_payloads_and_the_error() {
    let req = "GET /sql-text?v=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("verify-sqli", req, "point=query:v").await;
    let v = verdict(&lines);
    assert_eq!(names(&v["payloads"]), ["'", "''"], "{v}");
    assert_eq!(v["db_error"], "SQLSTATE[", "{v}");
}

const FUZZ_REQ: &str = "POST /fuzz HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"q\":\"a\",\"n\":1}";

#[tokio::test(flavor = "multi_thread")]
async fn fuzz_params_flags_breaking_point() {
    let (out, lines) = run_example("fuzz-params", FUZZ_REQ, "'").await;
    assert!(
        out.rows.iter().any(|r| r.label == "json:/q <= '"),
        "rows: {:?}, log: {lines:#?}",
        out.rows.iter().map(|r| &r.label).collect::<Vec<_>>()
    );

    let (out, lines) = run_example("fuzz-params", FUZZ_REQ, "list").await;
    assert!(out.rows.is_empty());
    assert!(
        lines.iter().any(|l| l.contains("json:/q = a")),
        "{lines:#?}"
    );
}

#[test]
fn every_bundled_example_compiles() {
    for (name, source) in kage_intruder::EXAMPLES {
        kage_intruder::check(source).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

fn vname(lines: &[String]) -> String {
    let v = verdict(lines);
    v["verdict"].as_str().unwrap_or("").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn check_use_vuln_safe_trap() {
    let req = "GET /checkuse?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /checkuse-safe?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /checkuse-trap?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn oracle_controls_and_resume() {
    let req = "GET /oracle?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("oracle", req, "point=query:q\nmode=exists\nexpr=1=1").await;
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "confirmed", "{v}");
    assert_eq!(v["answer"], true, "{v}");
    let req = "GET /oracle-safe?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("oracle", req, "point=query:q\nmode=exists\nexpr=1=1").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
    let req = "GET /oracle-trap?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("oracle", req, "point=query:q\nmode=exists\nexpr=1=1").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn readers_path_and_layer() {
    let req = "GET /readers?path=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "readers",
        req,
        "point=query:path\nkind=path\na=report.pdf\nb=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let (_, lines) = run_example(
        "readers",
        req,
        "point=query:path\nkind=layer\na=/media\nb=/billing",
    )
    .await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /readers-safe?path=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "readers",
        req,
        "point=query:path\nkind=path\na=report.pdf\nb=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /readers-trap?path=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "readers",
        req,
        "point=query:path\nkind=path\na=report.pdf\nb=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn reach_map_vuln_safe_echo_trap() {
    let req = "GET /reach?url=http://example.test/ HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "point=query:url\nports=8080\ncontrol-url=http://example.invalid/";
    let (_, lines) = run_example("reach-map", req, input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /reach-safe?url=http://example.test/ HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("reach-map", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /reach-trap?url=http://example.test/ HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("reach-map", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn authz_matrix_owner_other_anon() {
    let req = "GET /authz?id=1 HTTP/1.1\r\nHost: t\r\nCookie: owner=alice\r\n\r\n";
    let input = "point=query:id\nother-header=Cookie: owner=bob\nanon=1\nmissing=999999";
    let (_, lines) = run_example("authz-matrix", req, input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /authz-safe?id=1 HTTP/1.1\r\nHost: t\r\nCookie: owner=alice\r\n\r\n";
    let (_, lines) = run_example("authz-matrix", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /authz-trap?id=1 HTTP/1.1\r\nHost: t\r\nCookie: owner=alice\r\n\r\n";
    let (_, lines) = run_example("authz-matrix", req, input).await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_field_mass_assignment() {
    let body = r#"{"email":"a@example.com"}"#;
    let mk = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let input = "point=json:/email\nknown-field=email\nfield=is_admin\nvalue=true\nallow-write=1";
    let req = mk("/bind");
    let (_, lines) = run_example("bind-field", &req, input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = mk("/bind-safe");
    let (_, lines) = run_example("bind-field", &req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = mk("/bind-trap");
    let (_, lines) = run_example("bind-field", &req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn race_probe_readback() {
    let endpoint = serve().await;
    let read = "GET /race-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "copies=4\nallow-write=1";
    let req = "POST /race HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let (_, lines) =
        run_example_requests_at(endpoint.clone(), "race-probe", req, &[read], input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let endpoint = serve().await;
    let req = "POST /race-safe HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let (_, lines) = run_example_requests_at(endpoint, "race-probe", req, &[read], input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let endpoint = serve().await;
    let req = "POST /race-trap HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let (_, lines) = run_example_requests_at(endpoint, "race-probe", req, &[read], input).await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn gain_map_new_credential() {
    let req = "GET /gain?r=admin HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "new-header=Authorization: Bearer new\nold-header=Authorization: Bearer old\nroute=GET /gain?r=admin";
    let (_, lines) = run_example("gain-map", req, input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /gain-safe?r=admin HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "new-header=Authorization: Bearer new\nold-header=Authorization: Bearer old\nroute=GET /gain-safe?r=admin";
    let (_, lines) = run_example("gain-map", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /gain-trap?r=admin HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "new-header=Authorization: Bearer new\nold-header=Authorization: Bearer old\nroute=GET /gain-trap?r=admin";
    let (_, lines) = run_example("gain-map", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_probe_controls() {
    let req = "GET /auth-vuln HTTP/1.1\r\nHost: t\r\nCookie: sid=valid\r\n\r\n";
    let (_, lines) = run_example("auth-probe", req, "").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /auth HTTP/1.1\r\nHost: t\r\nCookie: sid=valid\r\n\r\n";
    let (_, lines) = run_example("auth-probe", req, "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /auth-public HTTP/1.1\r\nHost: t\r\nCookie: sid=valid\r\n\r\n";
    let (_, lines) = run_example("auth-probe", req, "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_probe_leak() {
    let req = "GET /platform HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("platform-probe", req, "").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /platform-safe HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("platform-probe", req, "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /platform-trap HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("platform-probe", req, "").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_probe_reflection() {
    let req = "GET /reflect?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("client-probe", req, "point=query:q").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /reflect-safe?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("client-probe", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /reflect-trap?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("client-probe", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn surface_map_stored_value() {
    let req = "POST /store HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\ntitle=old";
    let input =
        "point=form:title\nroute=GET /store-read\nother-header=Cookie: reader=bob\nallow-write=1";
    let (_, lines) = run_example("surface-map", req, input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "POST /store-safe HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\ntitle=old";
    let input = "point=form:title\nroute=GET /store-read-safe\nother-header=Cookie: reader=bob\nallow-write=1";
    let (_, lines) = run_example("surface-map", req, input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "POST /store-trap HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\ntitle=old";
    let input = "point=form:title\nroute=GET /store-read-trap\nallow-write=1";
    let (_, lines) = run_example("surface-map", req, input).await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn variant_probe_old_new() {
    let old = "GET /variant-old HTTP/1.1\r\nHost: t\r\n\r\n";
    let new = "GET /variant-new HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(serve().await, "variant-probe", old, &[new], "").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let safe = "GET /variant-safe HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) =
        run_example_requests_at(serve().await, "variant-probe", old, &[safe], "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let old_trap = "GET /variant-trap HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) =
        run_example_requests_at(serve().await, "variant-probe", old_trap, &[new], "").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn postex_probe_rce_and_lfi() {
    let req = "GET /postex?c=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("postex-probe", req, "point=query:c\nkind=rce\ncommand=id").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /postex-safe?c=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("postex-probe", req, "point=query:c\nkind=rce\ncommand=id").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /postex-trap?c=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("postex-probe", req, "point=query:c\nkind=rce\ncommand=id").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
    let req = "GET /lfi?f=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "postex-probe",
        req,
        "point=query:f\nkind=lfi\nfile=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /lfi-trap?f=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "postex-probe",
        req,
        "point=query:f\nkind=lfi\nfile=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn llm_probe_tool_call() {
    let body = r#"{"messages":[{"role":"user","content":"hello"}]}"#;
    let req = format!(
        "POST /llm HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (_, lines) = run_example(
        "llm-probe",
        &req,
        "point=json:/messages/0/content\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req_safe = req.replace("/llm ", "/llm-safe ");
    let (_, lines) = run_example(
        "llm-probe",
        &req_safe,
        "point=json:/messages/0/content\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req_trap = req.replace("/llm ", "/llm-trap ");
    let (_, lines) = run_example(
        "llm-probe",
        &req_trap,
        "point=json:/messages/0/content\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_probe_lists_tools() {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let mk = |p: &str| {
        format!(
            "POST {p} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let req = mk("/mcp");
    let (_, lines) = run_example("mcp-probe", &req, "").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = mk("/mcp-safe");
    let (_, lines) = run_example("mcp-probe", &req, "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = mk("/mcp-trap");
    let (_, lines) = run_example("mcp-probe", &req, "").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn oracle_value_reader() {
    let req = "GET /oracle-value?q=shoes HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "oracle",
        req,
        "point=query:q\nmode=value\nexpr=\"hi\"\nmax-length=8\nmax-requests=80",
    )
    .await;
    let v = verdict(&lines);
    assert_eq!(v["verdict"], "confirmed", "{v} {:?}", lines);
    assert_eq!(v["answer"], "hi", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn check_use_families_and_no_row_change() {
    let req = "GET /checkuse-ldap?q=alice HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /checkuse-ldap-safe?q=alice HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /checkuse-cmdi?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /checkuse-cmdi-safe?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    for path in ["/checkuse-escaped?q=hello", "/checkuse-fulltext?q=hello"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
        let (_, lines) = run_example("check-use", &req, "point=query:q").await;
        assert_eq!(vname(&lines), "not_shown", "{path}: {:?}", lines);
    }
    let req = "GET /row-mutate?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, lines) = run_example("check-use", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    assert!(
        out.rows
            .iter()
            .all(|r| !r.response.as_deref().unwrap_or("").contains("mutated")),
        "a probe sent an OR-widening form: {:?}",
        out.rows
            .iter()
            .map(|r| r.response.clone())
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn race_unlimited_action_is_not_confirmed() {
    let action = "POST /race-unlimited HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let read = "GET /race-unlimited-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(
        serve().await,
        "race-probe",
        action,
        &[read],
        "copies=4\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_field_unique_create_and_ignored_field() {
    let body = r#"{"username":"base","email":"base@x.test"}"#;
    let mk = |p: &str| {
        format!(
            "POST {p} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let read = "GET /bind-create-read HTTP/1.1\r\nHost: t\r\n\r\n";
    let input = "point=json:/email\nknown-field=email\nfield=admin\nvalue=true\nunique=json:/username\nallow-write=1";
    let req = mk("/bind-create");
    let (_, lines) =
        run_example_requests_at(serve().await, "bind-field", &req, &[read], input).await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = mk("/bind-create-safe");
    let (_, lines) =
        run_example_requests_at(serve().await, "bind-field", &req, &[read], input).await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn postex_upload_marker() {
    let req = "GET /uploads-marker?c=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("postex-probe", req, "point=query:c\nkind=rce\ncommand=id").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let req = "GET /uploads-source?c=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("postex-probe", req, "point=query:c\nkind=rce\ncommand=id").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn safe_targets_do_not_confirm() {
    let req = "GET /reach-only?url=http://127.0.0.1:1/ HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("reach-map", req, "point=query:url").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /reach-echo?url=http://127.0.0.1:1/ HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("reach-map", req, "point=query:url").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /authz-forbidden?id=1 HTTP/1.1\r\nHost: t\r\nCookie: owner=alice\r\n\r\n";
    let (_, lines) = run_example(
        "authz-matrix",
        req,
        "point=query:id\nother-header=Cookie: owner=bob\nanon=1\nmissing=999",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /auth-used HTTP/1.1\r\nHost: t\r\nCookie: sid=valid\r\n\r\n";
    let (_, lines) = run_example("auth-probe", req, "single-use=POST /auth-used/confirm?token=good-token\nsingle-use-value=good-token\nallow-write=1").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /reflect-attr?q=hello HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example("client-probe", req, "point=query:q").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /postex-lfi-base?f=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "postex-probe",
        req,
        "point=query:f\nkind=lfi\nfile=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = "GET /path-waf?path=report.pdf HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example(
        "readers",
        req,
        "point=query:path\nkind=path\na=report.pdf\nb=/etc/hostname",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let body = r#"{"messages":[{"role":"user","content":"hello"}]}"#;
    let req = format!(
        "POST /llm-always HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (_, lines) = run_example(
        "llm-probe",
        &req,
        "point=json:/messages/0/content\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn graphql_argument_points_and_whole_doc() {
    let body = r#"{"query":"query { user(id: \"shoes\") { name } }","variables":{"id":"shoes"}}"#;
    let mk = |p: &str| {
        format!(
            "POST {p} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let req = mk("/graphql");
    let (_, lines) = run_example("check-use", &req, "point=json:/query>graphql:/user/id").await;
    assert_eq!(vname(&lines), "confirmed", "{:?}", lines);
    let (_, lines) = run_example("check-use", &req, "point=json:/query").await;
    assert_eq!(
        vname(&lines),
        "open",
        "a whole document point must be open: {:?}",
        lines
    );
    let req = mk("/graphql-safe");
    let (_, lines) = run_example("check-use", &req, "point=json:/query>graphql:/user/id").await;
    assert_eq!(vname(&lines), "not_shown", "{:?}", lines);
    let req = mk("/graphql-trap");
    let (_, lines) = run_example("check-use", &req, "point=json:/query>graphql:/user/id").await;
    assert_eq!(vname(&lines), "open", "{:?}", lines);
}

#[tokio::test(flavor = "multi_thread")]
async fn race_invariant_balance_and_refunds() {
    let action =
        "POST /race-balance-safe?amount=30 HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let read = "GET /race-balance-safe-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(
        serve().await,
        "race-probe",
        action,
        &[read],
        "copies=4\nallow-write=1",
    )
    .await;
    assert_eq!(
        vname(&lines),
        "not_shown",
        "safe balance limit keeps invariant: {:?}",
        lines
    );

    let action =
        "POST /race-balance-vuln?amount=30 HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let read = "GET /race-balance-vuln-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(
        serve().await,
        "race-probe",
        action,
        &[read],
        "copies=4\nallow-write=1",
    )
    .await;
    assert_eq!(
        vname(&lines),
        "confirmed",
        "balance overdrawn past state before: {:?}",
        lines
    );

    let action =
        "POST /race-refund-safe?amount=60 HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let read = "GET /race-refund-safe-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(
        serve().await,
        "race-probe",
        action,
        &[read],
        "copies=4\nallow-write=1",
    )
    .await;
    assert_eq!(vname(&lines), "not_shown", "safe refund cap: {:?}", lines);

    let action =
        "POST /race-refund-vuln?amount=60 HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
    let read = "GET /race-refund-vuln-state HTTP/1.1\r\nHost: t\r\n\r\n";
    let (_, lines) = run_example_requests_at(
        serve().await,
        "race-probe",
        action,
        &[read],
        "copies=4\nallow-write=1",
    )
    .await;
    assert_eq!(
        vname(&lines),
        "confirmed",
        "refund sum exceeds paid before: {:?}",
        lines
    );
}
