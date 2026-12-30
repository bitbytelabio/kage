//! Ready-made tamper hook recipes: a name, a phase, its parameters and a renderer to Rhai source.
//! Every recipe is self-contained (only function definitions) so the proxy can dry-run it or load
//! it directly.

use std::collections::BTreeMap;

/// One recipe parameter: name, default (None = required) and a one-line description.
pub struct RecipeParam {
    pub name: &'static str,
    pub default: Option<&'static str>,
    pub description: &'static str,
}

/// A bundled recipe.
pub struct Recipe {
    pub name: &'static str,
    pub phase: &'static str,
    pub description: &'static str,
    pub params: &'static [RecipeParam],
}

const fn p(
    name: &'static str,
    default: Option<&'static str>,
    description: &'static str,
) -> RecipeParam {
    RecipeParam {
        name,
        default,
        description,
    }
}

/// Every bundled recipe, in menu order.
pub const RECIPES: &[Recipe] = &[
    Recipe {
        name: "fresh-token",
        phase: "request",
        description: "Put a fresh token into a header on every request (generated, or copied from a cookie, header or literal).",
        params: &[
            p("header", Some("X-Token"), "Header to set"),
            p(
                "source",
                Some("random:16"),
                "random:N, cookie:NAME, header:NAME or value:TEXT",
            ),
            p("prefix", Some(""), "Text put before the token"),
        ],
    },
    Recipe {
        name: "csrf",
        phase: "request",
        description: "Copy a CSRF token into the header the app checks, and optionally into a form/query parameter.",
        params: &[
            p("header", Some("X-XSRF-TOKEN"), "Header to set"),
            p("cookie", Some("XSRF-TOKEN"), "Cookie holding the token"),
            p("param", None, "Optional form/query parameter to set too"),
        ],
    },
    Recipe {
        name: "sign-request",
        phase: "request",
        description: "Sign every request (method, target, newline, body) and put the digest into a header.",
        params: &[
            p("header", Some("X-Signature"), "Header to set"),
            p("secret", None, "Shared secret or key"),
            p(
                "algorithm",
                Some("hmac-sha256"),
                "hmac-sha256, hmac-sha1, sha256 or md5",
            ),
            p(
                "prefix",
                Some(""),
                "Text put before the digest (for example sha256=)",
            ),
        ],
    },
    Recipe {
        name: "reencrypt-body",
        phase: "request",
        description: "Decode, decrypt and optionally edit a body, then encrypt it again in place.",
        params: &[
            p("key", None, "Hex key"),
            p(
                "iv",
                Some(""),
                "Hex IV (cbc/ctr); aes-gcm uses a 12-byte nonce",
            ),
            p(
                "cipher",
                Some("aes-cbc"),
                "aes-cbc, aes-ctr, aes-gcm or xor",
            ),
            p(
                "encoding",
                Some("base64"),
                "Body encoding: base64, hex or raw",
            ),
            p(
                "out-key",
                None,
                "Key for the new body (default key: reuse key)",
            ),
            p(
                "out-iv",
                None,
                "IV for the new body (default key: reuse iv)",
            ),
            p(
                "out-cipher",
                None,
                "Cipher for the new body (default key: reuse cipher)",
            ),
            p("find", None, "Optional plaintext text to replace"),
            p("replace", Some(""), "Replacement for find"),
        ],
    },
    Recipe {
        name: "header-both",
        phase: "request",
        description: "Add a header to every request, scanner tool and browser alike.",
        params: &[
            p("name", None, "Header name"),
            p("value", None, "Header value"),
            p("mode", Some("set"), "set (replace) or add"),
        ],
    },
    Recipe {
        name: "keep-session",
        phase: "request",
        description: "Keep a session cookie on every request by injecting it into the Cookie header.",
        params: &[
            p("name", Some("session"), "Cookie name"),
            p("value", None, "Cookie value"),
        ],
    },
];

/// Recipe `name` by its exact name.
pub fn recipe(name: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|r| r.name == name)
}

/// Rhai string literal for `s` (JSON escapes are valid Rhai escapes).
fn lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn required<'a>(
    params: &'a BTreeMap<String, String>,
    recipe: &str,
    name: &str,
) -> Result<&'a str, String> {
    params
        .get(name)
        .filter(|v| !v.is_empty())
        .map(String::as_str)
        .ok_or_else(|| format!("recipe {recipe} needs params.{name}"))
}

const COOKIE_FN: &str = r#"fn cookie_get(req, name) {
    let c = req.get_header("Cookie");
    if c == () { return (); }
    for part in c.split(";") {
        let p = part;
        p.trim();
        let eq = p.index_of("=");
        if eq >= 0 {
            let n = p.sub_string(0, eq);
            n.trim();
            if n == name { return p.sub_string(eq + 1); }
        }
    }
    ()
}
"#;

/// Renders recipe `name` with `params` into `(phase, Rhai source)`.
pub fn render_recipe(
    name: &str,
    params: &BTreeMap<String, String>,
) -> Result<(String, String), String> {
    let r = recipe(name).ok_or_else(|| {
        let names: Vec<&str> = RECIPES.iter().map(|r| r.name).collect();
        format!("unknown recipe {name:?}; recipes: {}", names.join(", "))
    })?;
    let get = |key: &str, fallback: &str| {
        params
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .unwrap_or(fallback)
            .to_owned()
    };
    let need = |key: &str| required(params, name, key).map(str::to_owned);
    let source = match name {
        "fresh-token" => {
            let header = get("header", "X-Token");
            let source = get("source", "random:16");
            let prefix = get("prefix", "");
            let value_expr = if let Some(n) = source.strip_prefix("random:") {
                let n: i64 = n.parse().map_err(|_| {
                    format!("fresh-token: source random:N needs a number, got {source:?}")
                })?;
                if !(1..=64).contains(&n) {
                    return Err("fresh-token: random:N must be 1 to 64".to_owned());
                }
                format!("hex_encode(random_bytes({n}))")
            } else if let Some(c) = source.strip_prefix("cookie:") {
                format!("cookie_get(req, {})", lit(c))
            } else if let Some(h) = source.strip_prefix("header:") {
                format!("req.get_header({})", lit(h))
            } else if let Some(v) = source.strip_prefix("value:") {
                lit(v)
            } else {
                return Err(format!(
                    "fresh-token: source must be random:N, cookie:NAME, header:NAME or value:TEXT, got {source:?}"
                ));
            };
            format!(
                "// Fresh token ({header})\n{COOKIE_FN}fn on_request(req) {{\n    let tok = {value_expr};\n    if tok != () {{\n        req.set_header({}, {prefix} + `${{tok}}`);\n    }}\n}}\n",
                lit(&header),
                prefix = lit(&prefix),
            )
        }
        "csrf" => {
            let header = get("header", "X-XSRF-TOKEN");
            let cookie = get("cookie", "XSRF-TOKEN");
            let param_name = get("param", "");
            let body_patch = if param_name.is_empty() {
                String::new()
            } else {
                let field = lit(&format!("(^|&){}=[^&]*", regex_escape(&param_name)));
                // `$` stands for a group in a replacement.
                let kept = lit(&format!("${{1}}{}=", param_name.replace('$', "$$")));
                let new = lit(&format!("{param_name}="));
                format!(
                    r#"    let body = req.body_text;
    if body != "" {{
        let enc = url_encode(`${{tok}}`);
        if regex_is_match({field}, body) {{
            req.body_text = regex_replace_all({field}, body, {kept} + enc);
        }} else {{
            req.body_text = body + "&" + {new} + enc;
        }}
    }}
"#
                )
            };
            format!(
                "// CSRF token from cookie {cookie} into {header}\n{COOKIE_FN}fn on_request(req) {{\n    let tok = cookie_get(req, {});\n    if tok != () {{\n        req.set_header({}, `${{tok}}`);\n{body_patch}    }}\n}}\n",
                lit(&cookie),
                lit(&header),
            )
        }
        "sign-request" => {
            let header = get("header", "X-Signature");
            let secret = need("secret")?;
            let algorithm = get("algorithm", "hmac-sha256").to_ascii_lowercase();
            let prefix = get("prefix", "");
            let call = match algorithm.as_str() {
                "hmac-sha256" | "hs256" => format!("hmac_sha256_hex({}, data)", lit(&secret)),
                "hmac-sha1" | "hs1" => format!("hmac_sha1_hex({}, data)", lit(&secret)),
                "sha256" => "sha256_hex(data)".to_owned(),
                "md5" => "md5_hex(data)".to_owned(),
                other => {
                    return Err(format!(
                        "sign-request: algorithm must be hmac-sha256, hmac-sha1, sha256 or md5, got {other:?}"
                    ));
                }
            };
            format!(
                "// Request signature in {header}\nfn on_request(req) {{\n    let data = req.method + \" \" + req.path + (if req.raw_query == \"\" {{ \"\" }} else {{ \"?\" + req.raw_query }}) + \"\\n\" + req.body_text;\n    let sig = {call};\n    req.set_header({}, {prefix} + sig);\n}}\n",
                lit(&header),
                prefix = lit(&prefix),
            )
        }
        "reencrypt-body" => {
            let key = need("key")?;
            let iv = get("iv", "");
            let cipher = get("cipher", "aes-cbc").to_ascii_lowercase();
            let encoding = get("encoding", "base64").to_ascii_lowercase();
            let out_key = params
                .get("out-key")
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| key.clone());
            let out_iv = params
                .get("out-iv")
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| iv.clone());
            let out_cipher = params
                .get("out-cipher")
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| cipher.clone())
                .to_ascii_lowercase();
            let find = get("find", "");
            let replace = get("replace", "");
            let check = |c: &str| matches!(c, "aes-cbc" | "aes-ctr" | "aes-gcm" | "xor");
            if !check(&cipher) || !check(&out_cipher) {
                return Err(format!(
                    "reencrypt-body: cipher must be aes-cbc, aes-ctr, aes-gcm or xor, got {cipher:?}/{out_cipher:?}"
                ));
            }
            if !matches!(encoding.as_str(), "base64" | "hex" | "raw") {
                return Err(format!(
                    "reencrypt-body: encoding must be base64, hex or raw, got {encoding:?}"
                ));
            }
            let key_expr = |k: &str| {
                if k.len().is_multiple_of(2) && k.chars().all(|c| c.is_ascii_hexdigit()) {
                    format!("hex_decode({})", lit(k))
                } else {
                    lit(k)
                }
            };
            let crypt = |c: &str, key_e: &str, iv_s: &str, data: &str, dec: bool| -> String {
                match c {
                    "aes-cbc" => format!(
                        "aes_cbc_{}({key_e}, hex_decode({}), {data})",
                        if dec { "decrypt" } else { "encrypt" },
                        lit(iv_s)
                    ),
                    "aes-ctr" => format!(
                        "aes_ctr_{}({key_e}, hex_decode({}), {data})",
                        if dec { "decrypt" } else { "encrypt" },
                        lit(iv_s)
                    ),
                    "aes-gcm" => format!(
                        "aes_gcm_{}({key_e}, hex_decode({}), {data}, \"\")",
                        if dec { "decrypt" } else { "encrypt" },
                        lit(iv_s)
                    ),
                    _ => format!("xor({key_e}, {data})"),
                }
            };
            let decode = match encoding.as_str() {
                "base64" => "base64_decode(req.body_text)",
                "hex" => "hex_decode(req.body_text)",
                _ => "req.body",
            };
            let encode = match encoding.as_str() {
                "base64" => "base64_encode(out)",
                "hex" => "hex_encode(out)",
                _ => "out",
            };
            let edit = if find.is_empty() {
                String::new()
            } else {
                format!(
                    "    let text = plain.as_string();\n    plain = text.replace({}, {});\n",
                    lit(&find),
                    lit(&replace)
                )
            };
            format!(
                "// Re-encrypt body: {encoding}, {cipher}\nfn on_request(req) {{\n    let raw = {decode};\n    let plain = {dec};\n{edit}    let out = {enc};\n    let body = {encode};\n    req.body = body;\n    req.set_header(\"Content-Length\", `${{body.len()}}`);\n}}\n",
                dec = crypt(&cipher, &key_expr(&key), &iv, "raw", true),
                enc = crypt(&out_cipher, &key_expr(&out_key), &out_iv, "plain", false),
            )
        }
        "header-both" => {
            let name_h = need("name")?;
            let value = need("value")?;
            let mode = get("mode", "set");
            let setter = match mode.as_str() {
                "set" => "set_header",
                "add" => "add_header",
                other => {
                    return Err(format!(
                        "header-both: mode must be set or add, got {other:?}"
                    ));
                }
            };
            format!(
                "// Header {name_h} on every request\nfn on_request(req) {{\n    req.{setter}({}, {});\n}}\n",
                lit(&name_h),
                lit(&value),
            )
        }
        "keep-session" => {
            let cookie = get("name", "session");
            let value = need("value")?;
            let tpl = r#"// Keep session cookie @COOKIE@
fn on_request(req) {
    let cname = @COOKIE@;
    let cvalue = @VALUE@;
    let cur = req.get_header("Cookie");
    if cur == () {
        req.set_header("Cookie", cname + "=" + cvalue);
        return;
    }
    let out = "";
    let seen = false;
    for part in cur.split(";") {
        let p = part;
        p.trim();
        if p == "" { continue; }
        let seg = p;
        let eq = p.index_of("=");
        if eq >= 0 && p.sub_string(0, eq) == cname {
            seg = cname + "=" + cvalue;
            seen = true;
        }
        if out != "" { out += "; "; }
        out += seg;
    }
    if !seen {
        if out != "" { out += "; "; }
        out += cname + "=" + cvalue;
    }
    req.set_header("Cookie", out);
}
"#;
            tpl.replace("@COOKIE@", &lit(&cookie))
                .replace("@VALUE@", &lit(&value))
        }
        other => return Err(format!("recipe {other:?} has no renderer")),
    };
    Ok((r.phase.to_owned(), source))
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if "\\.^$|?*+()[]{}-".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Program, Request};

    fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn req() -> Request {
        Request {
            scheme: "https".to_owned(),
            host: "app.test".to_owned(),
            port: "443".to_owned(),
            method: "POST".to_owned(),
            path: "/api".to_owned(),
            raw_query: "a=1".to_owned(),
            headers: BTreeMap::from([(
                "Cookie".to_owned(),
                vec!["XSRF-TOKEN=tok123; other=1".to_owned()],
            )]),
            body: b"q=1".to_vec(),
        }
    }

    #[test]
    fn every_recipe_compiles_with_its_required_params() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            ("fresh-token", &[]),
            ("csrf", &[]),
            ("sign-request", &[("secret", "s3cret")]),
            (
                "reencrypt-body",
                &[
                    ("key", "00112233445566778899aabbccddeeff"),
                    ("iv", "00112233445566778899aabbccddeeff"),
                ],
            ),
            ("header-both", &[("name", "X-Test"), ("value", "1")]),
            ("keep-session", &[("value", "abc")]),
        ];
        assert_eq!(
            cases.len(),
            RECIPES.len(),
            "every bundled recipe has a test"
        );
        for (name, p) in cases {
            let (phase, source) = render_recipe(name, &params(p)).expect("renders");
            Program::compile(&phase, source.as_bytes())
                .unwrap_or_else(|e| panic!("{name}: {e}\n{source}"));
        }
        assert!(
            render_recipe("sign-request", &BTreeMap::new())
                .unwrap_err()
                .contains("needs params.secret")
        );
        assert!(
            render_recipe("nope", &BTreeMap::new())
                .unwrap_err()
                .contains("unknown recipe")
        );
    }

    #[test]
    fn fresh_token_csrf_and_session_recipes_rewrite_requests() {
        for (name, p, header, expect) in [
            (
                "fresh-token",
                params(&[("header", "X-Token"), ("source", "cookie:other")]),
                "X-Token",
                "1",
            ),
            (
                "fresh-token",
                params(&[("header", "X-Random"), ("source", "random:8")]),
                "X-Random",
                "",
            ),
            (
                "csrf",
                params(&[("header", "X-CSRF-Token"), ("cookie", "XSRF-TOKEN")]),
                "X-CSRF-Token",
                "tok123",
            ),
            (
                "keep-session",
                params(&[("name", "session"), ("value", "keep")]),
                "Cookie",
                "session=keep",
            ),
            (
                "header-both",
                params(&[("name", "X-Test"), ("value", "yes")]),
                "X-Test",
                "yes",
            ),
        ] {
            let (phase, source) = render_recipe(name, &p).expect("renders");
            let prog = Program::compile(&phase, source.as_bytes()).expect("compiles");
            let mut r = req();
            prog.run_request(&mut r, None)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let got = r
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(header))
                .map(|(_, v)| v.join("; "))
                .unwrap_or_default();
            assert!(got.contains(expect), "{name}: {header}={got:?}");
            if name == "fresh-token" && header == "X-Random" {
                assert_eq!(got.len(), 16, "random:8 is 8 hex bytes: {got}");
            }
            if name == "csrf" {
                let cookie = r.headers.get("Cookie").expect("cookie kept").join("; ");
                assert!(cookie.contains("other=1"), "other cookies kept: {cookie}");
            }
        }
    }

    #[test]
    fn sign_request_signs_method_target_and_body() {
        let (phase, source) = render_recipe(
            "sign-request",
            &params(&[
                ("header", "X-Signature"),
                ("secret", "s3cret"),
                ("prefix", "sha256="),
            ]),
        )
        .expect("renders");
        let prog = Program::compile(&phase, source.as_bytes()).expect("compiles");
        let mut r = req();
        prog.run_request(&mut r, None).expect("runs");
        let got = r.headers.get("X-Signature").expect("header").join("");
        let data = b"POST /api?a=1\nq=1";
        let expected = format!("sha256={}", hmac_sha256_hex("s3cret", data));
        assert_eq!(got, expected);
    }

    #[test]
    fn reencrypt_body_decrypts_edits_and_reencrypts() {
        let (phase, source) = render_recipe(
            "reencrypt-body",
            &params(&[
                ("key", "k"),
                ("cipher", "xor"),
                ("encoding", "raw"),
                ("find", "q=1"),
                ("replace", "q=2"),
            ]),
        )
        .expect("renders");
        let prog = Program::compile(&phase, source.as_bytes()).expect("compiles");
        let mut r = req();
        r.body = xor_with("k", b"q=1");
        prog.run_request(&mut r, None).expect("runs");
        assert_eq!(
            r.body,
            xor_with("k", b"q=2"),
            "plaintext edited before re-encrypting"
        );
        assert_eq!(r.headers.get("Content-Length"), Some(&vec!["3".to_owned()]));
    }

    #[test]
    fn a_csrf_parameter_is_replaced_where_it_stands() {
        for (param, body, want) in [
            ("csrf", "a=1&csrf=old&b=2", "a=1&csrf=tok123&b=2"),
            ("csrf", "csrf=old", "csrf=tok123"),
            ("csrf", "xcsrf=1", "xcsrf=1&csrf=tok123"),
            ("a.b", "axb=1&a.b=old", "axb=1&a.b=tok123"),
            ("t[$1]", "t[$1]=old&b=2", "t[$1]=tok123&b=2"),
            ("a`${b}\"", "b=2", "b=2&a`${b}\"=tok123"),
            ("csrf", "", ""),
        ] {
            let (phase, source) =
                render_recipe("csrf", &params(&[("param", param)])).expect("renders");
            let prog = Program::compile(&phase, source.as_bytes())
                .unwrap_or_else(|e| panic!("{param}: {e}\n{source}"));
            let mut r = req();
            r.body = body.as_bytes().to_vec();
            prog.run_request(&mut r, None).expect("runs");
            assert_eq!(String::from_utf8_lossy(&r.body), want, "{param}");
        }
    }

    /// Also when the new body is the old one, whose length nobody corrects.
    #[test]
    fn a_reencrypted_body_has_its_own_length() {
        for (encoding, body) in [("base64", "AQID"), ("hex", "010203")] {
            let (phase, source) = render_recipe(
                "reencrypt-body",
                &params(&[("key", "k"), ("cipher", "xor"), ("encoding", encoding)]),
            )
            .expect("renders");
            let prog = Program::compile(&phase, source.as_bytes()).expect("compiles");
            let mut r = req();
            r.body = body.as_bytes().to_vec();
            prog.run_request(&mut r, None).expect("runs");
            assert_eq!(r.body, body.as_bytes(), "{encoding}");
            let length = r.headers.get("Content-Length").expect("a length");
            assert_eq!(*length, [body.len().to_string()], "{encoding}");
        }
    }

    fn xor_with(key: &str, data: &[u8]) -> Vec<u8> {
        let mut engine = rhai::Engine::new();
        crate::register_stdlib(&mut engine);
        let mut scope = rhai::Scope::new();
        scope.push("key", key.to_owned());
        scope.push("data", rhai::Dynamic::from_blob(data.to_vec()));
        engine
            .eval_with_scope::<rhai::Blob>(&mut scope, "xor(key, data)")
            .expect("xor")
    }

    fn hmac_sha256_hex(key: &str, data: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key.as_bytes())
            .expect("hmac key");
        mac.update(data);
        hex::encode(mac.finalize().into_bytes())
    }
}
