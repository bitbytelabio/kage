//! Allocation-free URL parts for absolute URLs as history records them, and the path
//! templates the exchange index groups endpoints by.

use std::borrow::Cow;

/// `host[:port]` of an absolute URL.
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// The lower-case host name of `url`, without userinfo, port or IPv6 brackets.
pub fn hostname(url: &str) -> String {
    let host = host_of(url);
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(h, _)| h),
        None => match host.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        },
    };
    host.to_ascii_lowercase()
}

/// The path (`/` when empty) and the query (without `?`) of an absolute URL.
pub fn path_query(url: &str) -> (&str, &str) {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    (if path.is_empty() { "/" } else { path }, query)
}

/// The file extension of the last path segment, `""` when it has none.
pub fn extension(path: &str) -> &str {
    let last = path.rsplit('/').next().unwrap_or(path);
    last.rsplit_once('.').map_or("", |(_, ext)| ext)
}

/// Whether `hay` contains `needle` ignoring ASCII case (no allocation).
pub fn contains_ci(hay: &str, needle: &str) -> bool {
    let nb = needle.as_bytes();
    let Some(&first) = nb.first() else {
        return true;
    };
    let hb = hay.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let lo = first.to_ascii_lowercase();
    let hi = first.to_ascii_uppercase();
    let end = hb.len() - nb.len() + 1;
    let rest = &nb[1..];
    hb[..end]
        .iter()
        .enumerate()
        .any(|(i, &b)| (b == lo || b == hi) && hb[i + 1..i + nb.len()].eq_ignore_ascii_case(rest))
}

/// `reNumeric` (`^\d+$`, ASCII digits).
fn is_numeric(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_digit)
}

/// `reUUID` (`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).
fn is_uuid(s: &[u8]) -> bool {
    s.len() == 36
        && s.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// `reHex` (`^[0-9a-fA-F]{16,}$`).
fn is_hex(s: &[u8]) -> bool {
    s.len() >= 16 && s.iter().all(u8::is_ascii_hexdigit)
}

/// Whether `part` (a piece of a segment between `-`/`_`) reads as a word: all lowercase
/// letters; all uppercase letters; camelCase/PascalCase (letters only, no two uppercase in a
/// row, last letter lowercase); lowercase letters then 1-2 digits (`oauth2`, `v10`); or 1-3
/// digits.
fn is_word(part: &[u8]) -> bool {
    if part.is_empty() {
        return false;
    }
    if part.iter().all(u8::is_ascii_lowercase) || part.iter().all(u8::is_ascii_uppercase) {
        return true;
    }
    if part.iter().all(u8::is_ascii_alphabetic) {
        let no_upper_run = part
            .windows(2)
            .all(|w| !(w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase()));
        return no_upper_run && part.last().is_some_and(u8::is_ascii_lowercase);
    }
    if part.len() <= 3 && part.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let letters = part.iter().take_while(|b| b.is_ascii_lowercase()).count();
    let digits = part.len() - letters;
    letters > 0 && (1..=2).contains(&digits) && part[letters..].iter().all(u8::is_ascii_digit)
}

/// Whether segment `s` is built from words (`organization-memberships`, `getUserSettings`).
/// Empty pieces are skipped.
fn is_wordy(s: &[u8]) -> bool {
    s.split(|&b| b == b'-' || b == b'_')
        .filter(|p| !p.is_empty())
        .all(is_word)
}

/// `{token}`: 20+ of `[A-Za-z0-9_-]` that is not wordy.
fn is_token(s: &[u8]) -> bool {
    s.len() >= 20
        && s.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        && !is_wordy(s)
}

/// The placeholder for an identifier segment: `{id}` (digits), `{uuid}`, `{hex}` (16+ hex
/// digits), `{token}` (20+ word characters or dashes that do not read as words); `None` for a
/// name.
pub fn id_placeholder(seg: &str) -> Option<&'static str> {
    let b = seg.as_bytes();
    if is_numeric(b) {
        Some("{id}")
    } else if is_uuid(b) {
        Some("{uuid}")
    } else if is_hex(b) {
        Some("{hex}")
    } else if is_token(b) {
        Some("{token}")
    } else {
        None
    }
}

/// Collapses high-cardinality path segments into placeholders so instances do not flood the
/// graph (`/user/123` → `/user/{id}`), per [`id_placeholder`]. An identifier with a short file
/// extension keeps it (`/u/123.json` → `/u/{id}.json`). Segments made of words
/// (`organization-memberships`) stay. The classes are ASCII, so a byte test per segment
/// decides.
pub fn template_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let segs: Vec<Cow<'_, str>> = path
        .split('/')
        .map(|seg| {
            if let Some(p) = id_placeholder(seg) {
                return Cow::Borrowed(p);
            }
            if let Some((stem, ext)) = seg.rsplit_once('.')
                && !stem.is_empty()
                && (1..=5).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                && let Some(p) = id_placeholder(stem)
            {
                return Cow::Owned(format!("{p}.{ext}"));
            }
            Cow::Borrowed(seg)
        })
        .collect();
    segs.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parts() {
        assert_eq!(host_of("https://a.test:8443/x/y?q=1"), "a.test:8443");
        assert_eq!(host_of("http://a.test"), "a.test");
        assert_eq!(path_query("http://a.test"), ("/", ""));
        assert_eq!(path_query("http://a.test?x=1"), ("/", "x=1"));
        assert_eq!(path_query("http://a.test/a/b.js?v=2#f"), ("/a/b.js", "v=2"));
        assert_eq!(extension("/a/b.min.js"), "js");
        assert_eq!(extension("/a.d/b"), "");
        assert!(contains_ci("http://A.test/Login", "a.TEST/log"));
        assert!(contains_ci("x", ""));
        assert!(!contains_ci("ab", "abc"));
    }

    #[test]
    fn contains_ci_matches_naive_scan() {
        let naive = |h: &str, n: &str| {
            n.is_empty()
                || h.as_bytes()
                    .windows(n.len())
                    .any(|w| w.eq_ignore_ascii_case(n.as_bytes()))
        };
        let hays = [
            "",
            "a",
            "AaAaB",
            "https://Example.COM/api/v1/café?x=1",
            "zzzzzzzzzzzzzNeedle",
            "日本語テストAbC",
        ];
        let needles = [
            "",
            "a",
            "A",
            "aab",
            "example.com",
            "CAFÉ",
            "café",
            "needle",
            "NEEDLE!",
            "テストabc",
            "é?x=1",
            "zzzzzzzzzzzzzneedle",
            "https://example.com/api/v1/café?x=10",
        ];
        for h in hays {
            for n in needles {
                assert_eq!(contains_ci(h, n), naive(h, n), "hay={h:?} needle={n:?}");
            }
        }
    }

    #[test]
    fn host_names() {
        assert_eq!(hostname("http://[::1]:8080/x"), "::1");
        assert_eq!(hostname("http://u@Ex.COM:80/"), "ex.com");
        assert_eq!(hostname("https://u:p@Example.org/x?y"), "example.org");
    }

    #[test]
    fn templates_ids_and_uuids() {
        assert_eq!(
            template_path("/users/123/orders/550e8400-e29b-41d4-a716-446655440000"),
            "/users/{id}/orders/{uuid}"
        );
    }

    #[test]
    fn templates_hex_and_tokens() {
        assert_eq!(
            template_path("/blob/0123456789abcdef/s/abcdefghijklmnopqrstuvwx_-"),
            "/blob/{hex}/s/abcdefghijklmnopqrstuvwx_-"
        );
        assert_eq!(template_path(""), "/");
        assert_eq!(template_path("/a//b/"), "/a//b/");
    }

    #[test]
    fn templates_keep_word_routes_and_group_ids() {
        for (path, want) in [
            (
                "/api/v1/organization-memberships",
                "/api/v1/organization-memberships",
            ),
            (
                "/api/v1/notification_preferences",
                "/api/v1/notification_preferences",
            ),
            (
                "/api/v1/customer-payment-methods",
                "/api/v1/customer-payment-methods",
            ),
            (
                "/api/getOrganizationMembershipsList",
                "/api/getOrganizationMembershipsList",
            ),
            (
                "/oauth2-authorization-callbacks",
                "/oauth2-authorization-callbacks",
            ),
            ("/account-verification", "/account-verification"),
            ("/s/V1StGXR8_Z5jdHi6B-myT", "/s/{token}"),
            ("/t/01ARZ3NDEKTSV4RRFFQ69G5FAV", "/t/{token}"),
            (
                "/files/550e8400-e29b-41d4-a716-446655440000.json",
                "/files/{uuid}.json",
            ),
            ("/u/123.json", "/u/{id}.json"),
            ("/app.min.js", "/app.min.js"),
        ] {
            assert_eq!(template_path(path), want, "{path}");
        }
    }
}
