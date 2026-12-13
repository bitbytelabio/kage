//! Site map nodes as `history.map` sends them, and what a node selects: its label, the history
//! under it, its URL and the scope rule it adds.

use serde::Deserialize;

use crate::url::{host_of, hostname, path_query, template_path};

/// A `history.map` node.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct MapNode {
    /// `host`, `dir` or `endpoint`.
    pub k: String,
    /// `host[:port]`, `host[:port]/dir/…/` or `host[:port]/template`; an index endpoint ends
    /// in `/#`.
    pub key: String,
    /// The exchanges under the node.
    pub n: i64,
    /// An endpoint's methods; empty on other nodes.
    pub m: Vec<String>,
}

/// The last path segment: `dir/` for a directory, `/` for a directory's index endpoint.
pub fn label(node: &MapNode) -> String {
    let key = node.key.trim_end_matches('#');
    match node.k.as_str() {
        "host" => node.key.clone(),
        "dir" => format!(
            "{}/",
            key.trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
        ),
        _ if key.ends_with('/') => "/".into(),
        _ => key.rsplit('/').next().unwrap_or(key).to_owned(),
    }
}

/// Whether `url` lies under the site map node `kind`/`key` (`host[:port][/templated path][#]`):
/// a host matches by name (with or without its port), a directory by templated-path prefix,
/// an endpoint exactly (its path templated as the index templates it).
pub fn under_node(kind: &str, key: &str, url: &str) -> bool {
    let key = key.strip_suffix('#').unwrap_or(key);
    let (key_host, key_path) = key.find('/').map_or((key, ""), |i| key.split_at(i));
    let authority = host_of(url);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if !authority.eq_ignore_ascii_case(key_host) && !hostname(url).eq_ignore_ascii_case(key_host) {
        return false;
    }
    let path = template_path(path_query(url).0);
    match kind {
        "host" => true,
        "dir" => path.starts_with(key_path),
        _ => path == key_path,
    }
}

/// A node's URL (`scheme://key`, `#` dropped) given the scheme its traffic uses.
pub fn node_url(scheme: &str, key: &str) -> String {
    format!("{scheme}://{}", key.trim_end_matches('#'))
}

/// The scope rule a node adds: its host for a host node, else its URL prefix.
pub fn scope_rule(kind: &str, scheme: &str, key: &str) -> String {
    if kind == "host" {
        key.split(':').next().unwrap_or(key).to_owned()
    } else {
        node_url(scheme, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(k: &str, key: &str) -> MapNode {
        MapNode {
            k: k.into(),
            key: key.into(),
            ..MapNode::default()
        }
    }

    #[test]
    fn node_urls_and_scope_rules() {
        assert_eq!(
            node_url("https", "a.test/api/v2/#"),
            "https://a.test/api/v2/"
        );
        assert_eq!(scope_rule("host", "https", "a.test:8443"), "a.test");
        assert_eq!(
            scope_rule("dir", "http", "a.test/api/"),
            "http://a.test/api/"
        );
    }

    #[test]
    fn labels_name_the_last_segment() {
        assert_eq!(label(&node("host", "b.test:8080")), "b.test:8080");
        assert_eq!(label(&node("endpoint", "a.test/#")), "/");
        assert_eq!(label(&node("dir", "a.test/api/")), "api/");
        assert_eq!(label(&node("endpoint", "a.test/api/users")), "users");
        assert_eq!(label(&node("endpoint", "a.test/api/v2/#")), "/");
        assert_eq!(label(&node("endpoint", "b.test:8080/login")), "login");
    }

    #[test]
    fn nodes_select_their_history() {
        assert!(under_node(
            "host",
            "127.0.0.1",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(under_node(
            "endpoint",
            "127.0.0.1/index.html",
            "http://127.0.0.1:8765/index.html"
        ));
        assert!(!under_node(
            "endpoint",
            "127.0.0.1/index.html",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(under_node(
            "dir",
            "a.test:8080/api/",
            "http://a.test:8080/api/users"
        ));
        assert!(!under_node("host", "a.test", "http://b.test/"));
        assert!(under_node(
            "endpoint",
            "127.0.0.1/#",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(!under_node(
            "endpoint",
            "127.0.0.1/#",
            "http://127.0.0.1:8765/index.html"
        ));
    }

    #[test]
    fn site_map_selection_matches_templated_paths() {
        let ep = |key: &str, url: &str| under_node("endpoint", key, url);
        assert!(ep(
            "api.test/users/{id}/orders",
            "https://api.test/users/123/orders?x=1"
        ));
        assert!(!ep(
            "api.test/users/{id}/orders",
            "https://api.test/users/123/orders/9"
        ));
        assert!(under_node(
            "dir",
            "api.test/users/{id}/",
            "https://api.test/users/42/orders"
        ));
        assert!(under_node("host", "::1", "http://[::1]:8080/api"));
        assert!(ep("::1/api", "http://[::1]:8080/api"));
        assert!(ep("a.test/#", "http://a.test"));
        assert!(!ep("a.test/#", "http://a.test/users"));
        assert!(!ep("a.test/user", "http://a.test/users"));
        assert!(!ep("a.test/user", "http://a.test/user-profile"));
        assert!(ep("a.test/api/v2/#", "http://a.test/api/v2/"));
        assert!(!ep("a.test/api/v2/#", "http://a.test/api/v2/x"));
        assert!(under_node("host", "A.Test", "http://a.test/x"));
    }
}
