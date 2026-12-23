//! The named parts of what a rule wrote, and which of them are secrets of their own.
//!
//! A part is one by its name (`apiKey`, `x-api-key`, `PHPSESSID`: read word by word, so neither
//! `shipping` nor `zipcode` holds a `pin` or a `code`) or, under any other name, by its looks. A
//! test must keep its proof: an order id, an address, a date, an amount or a version that the
//! answer shows is no secret because the request carried it too. So a part counts by its looks
//! only from [`LONG`] characters with capitals, small letters and digits mixed in one run: the
//! ids services hand out are shorter (ObjectId 24, ULID 26, Stripe's 27) or of one case (UUID),
//! while a token of 128 bits or more is not.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Shortest secret told by its looks.
const LONG: usize = 32;
/// Shortest run of letters and digits in one.
const LONG_RUN: usize = 20;
/// Shortest secret in a path a rule writes.
const IN_PATH: usize = 8;
/// How deep a text within a text is read.
const DEPTH: usize = 4;

/// Words that make a name a credential's.
const STRONG: &[&str] = &[
    "pass",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "auth",
    "authorization",
    "authentication",
    "session",
    "sess",
    "sid",
    "sessid",
    "cred",
    "creds",
    "credential",
    "credentials",
    "otp",
    "totp",
    "pin",
    "jwt",
    "sig",
    "signature",
    "csrf",
    "xsrf",
    "cookie",
    "bearer",
    "mfa",
    "tfa",
    "remember",
    "assertion",
    "nonce",
];
/// What a `key` is for when it is a credential; `key` alone is one too.
const KEYS: &[&str] = &[
    "api",
    "access",
    "private",
    "encryption",
    "signing",
    "master",
    "license",
    "app",
    "service",
    "client",
    "x",
    "shared",
    "hmac",
    "ssh",
    "webhook",
    "subscription",
    "function",
    "functions",
    "admin",
    "device",
];
/// What a `code` is for when it is a credential; alone it may be a product's or a country's.
const CODES: &[&str] = &[
    "access",
    "verify",
    "verification",
    "login",
    "sms",
    "reset",
    "activation",
    "recovery",
    "backup",
    "security",
    "invite",
    "device",
];
/// Other words run together in names of credentials (`PHPSESSID`, `accesstoken`).
const GLUED: &[&str] = &[
    "php",
    "j",
    "asp",
    "net",
    "id",
    "refresh",
    "new",
    "old",
    "my",
    "web",
    "user",
    "middleware",
    "key",
    "keys",
    "code",
];
/// Last words that make a name tell something about a credential.
const ABOUT: &[&str] = &[
    "type",
    "name",
    "user",
    "username",
    "email",
    "mail",
    "id",
    "length",
    "len",
    "count",
    "size",
    "expires",
    "expiry",
    "expiration",
    "exp",
    "at",
    "in",
    "ttl",
    "url",
    "uri",
    "link",
    "host",
    "path",
    "status",
    "version",
    "format",
    "hint",
    "date",
    "time",
    "created",
    "updated",
    "algorithm",
    "alg",
    "method",
    "mode",
    "scheme",
    "scope",
    "scopes",
    "label",
    "title",
    "description",
    "enabled",
    "required",
    "owner",
    "role",
    "policy",
    "limit",
];
/// Those whose `id` is the credential itself.
const BY_ID: &[&str] = &["session", "sess", "sid", "cookie", "sessid"];
/// Path segments after which the next one is a credential.
const BEFORE_SECRET: &[&str] = &["hook", "hooks", "webhook", "webhooks", "invite", "activate"];
/// Authorization schemes told by one word before the credential.
const SCHEMES: &[&str] = &[
    "bearer",
    "token",
    "basic",
    "digest",
    "apikey",
    "negotiate",
    "key",
    "jwt",
];

/// `word` as the known words it is run together from.
fn unglued(word: &str) -> Option<Vec<&'static str>> {
    // Longer than any of them, and long to take apart.
    if word.len() > 32 {
        return None;
    }
    if word.is_empty() {
        return Some(Vec::new());
    }
    let known = [STRONG, KEYS, CODES, GLUED];
    let mut starts = known
        .into_iter()
        .flatten()
        .filter(|k| word.starts_with(**k));
    starts.find_map(|k| {
        let mut rest = unglued(&word[k.len()..])?;
        rest.insert(0, k);
        Some(rest)
    })
}

/// The words of a name, in small letters.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut last = ' ';
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        let small_next = chars.peek().is_some_and(|n| n.is_lowercase());
        let starts = !last.is_alphanumeric()
            || (c.is_uppercase() && (last.is_lowercase() || small_next))
            || c.is_ascii_digit() != last.is_ascii_digit();
        if c.is_alphanumeric() {
            if starts {
                out.push(String::new());
            }
            if let Some(w) = out.last_mut() {
                w.extend(c.to_lowercase());
            }
        }
        last = c;
    }
    out
}

/// Whether a field called `name` holds a credential.
pub(crate) fn credential_name(name: &str) -> bool {
    // `PhpSessId` in words, `PHPSESSID` run together.
    let mut all: Vec<String> = Vec::new();
    for w in words(name)
        .into_iter()
        .filter(|w| !w.bytes().all(|b| b.is_ascii_digit()))
    {
        match unglued(&w) {
            Some(known) => all.extend(known.into_iter().map(str::to_owned)),
            None => all.push(w),
        }
    }
    let has = |list: &[&str]| all.iter().any(|w| list.contains(&w.as_str()));
    let Some(last) = all.last() else { return false };
    if all.len() > 1 && ABOUT.contains(&last.as_str()) && !(last == "id" && has(BY_ID)) {
        return false;
    }
    // A `pin code` is a postal one as well.
    let postal = all.len() == 2 && all[0] == "pin" && all[1] == "code";
    (has(STRONG) && !postal)
        || (has(&["key", "keys"]) && (all.len() == 1 || has(KEYS)))
        || (has(&["code"]) && has(CODES))
}

fn mixed(run: &str) -> bool {
    let has = |f: fn(&u8) -> bool| run.as_bytes().iter().any(f);
    has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_digit)
}

/// Whether `v` can only be a secret, whatever it is called.
fn looks_secret(v: &str) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"-_.~+/=".contains(&b);
    v.len() >= LONG
        && v.bytes().all(token)
        && v.split(|c: char| !c.is_ascii_alphanumeric() && c != '+')
            .any(|run| run.len() >= LONG_RUN && mixed(run))
}

/// Whether the path segment `v` reads like a token: capitals, small letters and digits, a digit
/// among letters.
fn token_segment(v: &str) -> bool {
    let within = |w: &[u8]| {
        w[0].is_ascii_alphabetic() && w[1].is_ascii_digit() && w[2].is_ascii_alphabetic()
    };
    v.len() >= IN_PATH && mixed(v) && v.as_bytes().windows(3).any(within)
}

/// Secrets among the parts of what a rule wrote.
#[derive(Default)]
pub(crate) struct SecretParts(Vec<String>);

impl SecretParts {
    pub(crate) fn into_secrets(self) -> Vec<String> {
        self.0
    }

    /// The part `v` called `name`, and what it is made of itself.
    fn part(&mut self, name: &str, v: &str, depth: usize) {
        let v = v.trim();
        let before = self.0.len();
        if depth > 0 {
            self.text(name, v.as_bytes(), depth - 1);
        }
        // A document counts by its own parts.
        let made_of_more = matches!(v.as_bytes().first(), Some(b'{' | b'[' | b'<'));
        if (credential_name(name) && !(made_of_more && self.0.len() > before)) || looks_secret(v) {
            self.0.push(v.to_owned());
        }
    }

    fn json(&mut self, name: &str, v: &serde_json::Value, depth: usize) {
        match v {
            serde_json::Value::String(s) => self.part(name, s, depth),
            serde_json::Value::Number(n) => self.part(name, &n.to_string(), 0),
            serde_json::Value::Array(a) => a.iter().for_each(|v| self.json(name, v, depth)),
            serde_json::Value::Object(o) => o.iter().for_each(|(k, v)| self.json(k, v, depth)),
            _ => {}
        }
    }

    pub(crate) fn form(&mut self, form: &[u8]) {
        for (k, v) in form_urlencoded::parse(form) {
            self.part(&k, &v, DEPTH);
        }
    }

    fn xml(&mut self, text: &str, depth: usize) -> bool {
        let Ok(doc) = roxmltree::Document::parse(text) else {
            return false;
        };
        for n in doc.descendants().filter(roxmltree::Node::is_element) {
            let name = n.tag_name().name();
            for t in n.children().filter(roxmltree::Node::is_text) {
                self.part(name, t.text().unwrap_or_default(), depth);
            }
            for a in n.attributes() {
                self.part(a.name(), a.value(), depth);
            }
        }
        true
    }

    /// The fields of a `multipart/form-data` body, files left out.
    fn multipart(&mut self, body: &[u8]) {
        let end = memchr::memchr(b'\n', body).unwrap_or(body.len());
        let boundary = body[..end].trim_ascii_end();
        if boundary.len() < 3 {
            return;
        }
        let mut at = boundary.len();
        while let Some(n) = memchr::memmem::find(&body[at..], boundary) {
            let field = &body[at..at + n];
            at += n + boundary.len();
            let gap = [&b"\r\n\r\n"[..], b"\n\n"].into_iter().find_map(|g| {
                let i = memchr::memmem::find(field, g)?;
                Some((i, i + g.len()))
            });
            let Some((head, value)) = gap else { continue };
            let head = String::from_utf8_lossy(&field[..head]);
            let given = |what: &str| {
                let mut params = head
                    .split([';', '\r', '\n'])
                    .filter_map(|p| p.split_once('='));
                params.find_map(|(k, v)| {
                    k.trim()
                        .eq_ignore_ascii_case(what)
                        .then(|| v.trim().trim_matches('"').to_owned())
                })
            };
            if let (Some(name), None) = (given("name"), given("filename")) {
                self.part(&name, &String::from_utf8_lossy(&field[value..]), DEPTH);
            }
        }
    }

    /// The parts of a body, or of a part that holds a document of its own; `name` is what an array
    /// or a bare string in it is called.
    fn text(&mut self, name: &str, body: &[u8], depth: usize) {
        let body = body.trim_ascii();
        match body.first() {
            Some(b'{' | b'[' | b'"') => {
                if let Ok(v) = serde_json::from_slice(body) {
                    self.json(name, &v, depth);
                }
            }
            Some(b'<') => {
                if let Ok(text) = std::str::from_utf8(body) {
                    self.xml(text, depth);
                }
            }
            _ if body.starts_with(b"--") => self.multipart(body),
            _ if body.contains(&b'=')
                && !body.iter().any(|b| b.is_ascii_whitespace() || *b == b'<') =>
            {
                for (k, v) in form_urlencoded::parse(body) {
                    // Without a second pair it may be a padded token.
                    if depth == DEPTH || body.contains(&b'&') {
                        self.part(&k, &v, depth);
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn body(&mut self, body: &[u8]) {
        self.text("", body, DEPTH);
    }

    /// A command and its argument: `auth <token>`.
    pub(crate) fn command(&mut self, text: &str) {
        if let Some((name, value)) = text.trim().split_once(' ')
            && !value.contains(' ')
        {
            self.part(name, value, 0);
        }
    }

    pub(crate) fn header(&mut self, name: &str, value: &[u8]) {
        let text = String::from_utf8_lossy(value);
        let set = name.eq_ignore_ascii_case("Set-Cookie");
        if set || name.eq_ignore_ascii_case("Cookie") {
            let pairs = text.split(';').take(if set { 1 } else { usize::MAX });
            for (n, v) in pairs.filter_map(|p| p.split_once('=')) {
                self.part(n.trim(), v.trim().trim_matches('"'), DEPTH);
            }
            return;
        }
        let (scheme, rest) = text.trim().split_once(' ').unwrap_or(("", &text));
        let scheme = scheme.to_ascii_lowercase();
        let schemed = SCHEMES.contains(&scheme.as_str());
        if !scheme.is_empty() && (schemed || credential_name(name)) {
            // `Bearer <token>`: the token alone tells as much.
            self.0.push(rest.trim().to_owned());
        }
        if scheme == "basic"
            && let Ok(plain) = STANDARD.decode(rest.trim())
            && let Some((_, pass)) = String::from_utf8_lossy(&plain).split_once(':')
        {
            self.0.push(pass.to_owned());
        }
        if matches!(text.trim_start().as_bytes().first(), Some(b'{' | b'[')) {
            self.body(value);
            return;
        }
        for (n, v) in text
            .split([',', ';', '&', ' '])
            .filter_map(|p| p.split_once('='))
        {
            let v = v.trim_matches('"');
            let digest = scheme == "digest" && matches!(n, "response" | "cnonce");
            if digest {
                self.0.push(v.to_owned());
            }
            self.part(n, v, 0);
            // `Credential=<key id>/<date>/<region>/…`
            if n.eq_ignore_ascii_case("credential")
                && let Some((id, _)) = v.split_once('/')
            {
                self.0.push(id.to_owned());
            }
        }
    }

    /// The query and the segments of a path and query a rule writes.
    pub(crate) fn path_query(&mut self, pq: &str) {
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        self.form(query.as_bytes());
        let mut hooked = false;
        for segment in path.split('/').filter(|s| !s.is_empty()) {
            let plain = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
            let digit = plain.bytes().any(|b| b.is_ascii_digit());
            if token_segment(&plain)
                || looks_secret(&plain)
                || (hooked && digit && plain.len() >= IN_PATH)
            {
                self.0.push(plain.into_owned());
            }
            hooked = BEFORE_SECRET.contains(&segment) || credential_name(segment);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_read_word_by_word() {
        for name in [
            "api_key",
            "apiKey",
            "x-api-key",
            "APIKEY",
            "key",
            "PHPSESSID",
            "JSESSIONID",
            "ASP.NET_SessionId",
            "connect.sid",
            "sessionId",
            "access_token",
            "accesstoken",
            "refreshToken",
            "XSRF-TOKEN",
            "csrfmiddlewaretoken",
            "client_secret",
            "clientSecret",
            "userPassword",
            "new_password",
            "password2",
            "otp",
            "pin",
            "reset_code",
            "X-Auth",
            "Signature",
            "Credential",
            "token",
        ] {
            assert!(credential_name(name), "{name}");
        }
        for name in [
            "shipping",
            "keyword",
            "zipcode",
            "zip_code",
            "author",
            "country_code",
            "code",
            "monkey",
            "sort_key",
            "primaryKey",
            "token_type",
            "tokenType",
            "key_id",
            "expires_in",
            "id",
            "order_id",
            "email",
            "auth_user",
            "session_name",
            "secretary",
            "passport",
            "passenger",
            "design",
            "user_code",
            "pincode",
            "confirmation_code",
            "ticket_id",
            "tokens_count",
            "signed",
            "opinion",
            "",
        ] {
            assert!(!credential_name(name), "{name}");
        }
    }
}
