//! Path templating for the exchange index: high-cardinality segments collapse into
//! placeholders so one endpoint groups its instances.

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
    use super::template_path;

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
