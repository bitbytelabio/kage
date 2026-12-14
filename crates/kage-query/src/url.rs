//! Allocation-free URL parts for absolute URLs as history records them, and the path
//! templates the exchange index groups endpoints by.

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
    needle.is_empty()
        || hay
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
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

/// `reLong` (`^[A-Za-z0-9_-]{24,}$`).
fn is_long(s: &[u8]) -> bool {
    s.len() >= 24
        && s.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// Collapses high-cardinality path segments into placeholders so instances do
/// not flood the graph (`/user/123` → `/user/{id}`): digits → `{id}`, a UUID → `{uuid}`, 16+ hex
/// digits → `{hex}`, 24+ word characters or dashes → `{token}`. The classes are ASCII, so a
/// byte test per segment decides.
pub fn template_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let segs: Vec<&str> = path
        .split('/')
        .map(|s| {
            let b = s.as_bytes();
            if b.is_empty() {
                s
            } else if is_numeric(b) {
                "{id}"
            } else if is_uuid(b) {
                "{uuid}"
            } else if is_hex(b) {
                "{hex}"
            } else if is_long(b) {
                "{token}"
            } else {
                s
            }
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
            "/blob/{hex}/s/{token}"
        );
        assert_eq!(template_path(""), "/");
        assert_eq!(template_path("/a//b/"), "/a//b/");
    }
}
