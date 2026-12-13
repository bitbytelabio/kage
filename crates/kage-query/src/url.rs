//! Allocation-free URL parts for absolute URLs as history records them.

/// `host[:port]` of an absolute URL.
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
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
}
