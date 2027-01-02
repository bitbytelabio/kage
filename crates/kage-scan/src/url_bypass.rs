//! PortSwigger's URL validation bypass cheat sheet (`data/url-cheatsheet-data`), embedded by
//! `build.rs`. Payloads hold the template slots `<attacker>` (a host the attacker controls) and
//! `<allowed>` (the host the target trusts).

/// The payload works inside a full URL.
pub const TAG_URL: u8 = 1;
/// The payload works as a bare host.
pub const TAG_HOST: u8 = 2;
/// The payload works as a CORS `Origin`.
pub const TAG_CORS: u8 = 4;

/// One cheat-sheet entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload {
    /// The list slug (file stem with `_` → `-`), one of [`LISTS`].
    pub list: &'static str,
    /// PortSwigger's id of the entry.
    pub id: &'static str,
    /// `None` when the entry has no prefix of its own (a caller's scheme goes there).
    pub prefix: Option<&'static str>,
    pub payload: &'static str,
    pub suffix: &'static str,
    pub description: &'static str,
    /// [`TAG_URL`] | [`TAG_HOST`] | [`TAG_CORS`] bits.
    pub tags: u8,
}

/// List slugs, sorted.
pub const LISTS: &[&str] = include!(concat!(env!("OUT_DIR"), "/url_lists.rs"));
/// Every payload, grouped by list in [`LISTS`] order; within a list in file order with
/// NUL-containing payloads last.
pub const PAYLOADS: &[Payload] = include!(concat!(env!("OUT_DIR"), "/url_payloads.rs"));

impl Payload {
    /// prefix (or `scheme` when it has none) + payload + suffix; `<attacker>` / `<allowed>`
    /// replaced when given, kept verbatim otherwise.
    pub fn render(&self, attacker: Option<&str>, allowed: Option<&str>, scheme: &str) -> String {
        let prefix = self.prefix.unwrap_or(scheme);
        let mut out = String::with_capacity(prefix.len() + self.payload.len() + self.suffix.len());
        out.push_str(prefix);
        match (attacker, allowed) {
            (None, None) => out.push_str(self.payload),
            (a, b) => {
                let mut p = self.payload.to_owned();
                if let Some(a) = a {
                    p = p.replace("<attacker>", a);
                }
                if let Some(b) = b {
                    p = p.replace("<allowed>", b);
                }
                out.push_str(&p);
            }
        }
        out.push_str(self.suffix);
        out
    }

    /// "URL", "HOST", "CORS" in that order.
    pub fn tag_names(&self) -> Vec<&'static str> {
        [(TAG_URL, "URL"), (TAG_HOST, "HOST"), (TAG_CORS, "CORS")]
            .into_iter()
            .filter(|(bit, _)| self.tags & bit != 0)
            .map(|(_, name)| name)
            .collect()
    }
}

/// `URL` / `HOST` / `CORS` (any case) → its bit; `""` or `any` → 0 (no filter); else `None`.
pub fn tag(name: &str) -> Option<u8> {
    match name.to_ascii_uppercase().as_str() {
        "" | "ANY" => Some(0),
        "URL" => Some(TAG_URL),
        "HOST" => Some(TAG_HOST),
        "CORS" => Some(TAG_CORS),
        _ => None,
    }
}

/// Payloads of `list` (`all`: every list, in [`LISTS`] order) carrying every bit of `tags`.
///
/// # Errors
/// `list` is neither `all` nor one of [`LISTS`]. Without cheat sheets every name is accepted and
/// selects nothing.
pub fn select(
    list: &str,
    tags: u8,
) -> Result<impl Iterator<Item = &'static Payload> + use<>, String> {
    // `None` = every list; borrowing the 'static slug keeps the iterator free of `list`.
    let only: Option<&'static str> = if list == "all" || PAYLOADS.is_empty() {
        None
    } else {
        Some(LISTS.iter().copied().find(|l| *l == list).ok_or_else(|| {
            format!(
                "unknown URL cheat sheet list {list:?}; lists: all, {}",
                LISTS.join(", ")
            )
        })?)
    };
    Ok(PAYLOADS
        .iter()
        .filter(move |p| only.is_none_or(|l| p.list == l) && p.tags & tags == tags))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn lists_and_payloads_agree() {
        for l in LISTS {
            assert!(PAYLOADS.iter().any(|p| p.list == *l), "{l} has no payloads");
        }
        for p in PAYLOADS {
            assert!(
                LISTS.contains(&p.list),
                "{} names unknown list {}",
                p.id,
                p.list
            );
        }
    }

    #[test]
    fn ids_unique_and_no_rendered_duplicates() {
        let mut ids = HashSet::new();
        let mut rendered = HashSet::new();
        for p in PAYLOADS {
            assert!(ids.insert(p.id), "duplicate id {}", p.id);
            assert!(
                rendered.insert((p.list, p.render(None, None, ""))),
                "duplicate payload {:?} in {}",
                p.payload,
                p.list
            );
        }
    }

    #[test]
    fn nul_payloads_come_last_in_each_list() {
        for l in LISTS {
            let mut seen_nul = false;
            for p in PAYLOADS.iter().filter(|p| p.list == *l) {
                let nul = p.render(None, None, "").contains('\0');
                assert!(
                    !seen_nul || nul,
                    "{l}: NUL-free {} after a NUL payload",
                    p.id
                );
                seen_nul |= nul;
            }
        }
    }

    #[test]
    fn tags_and_selection() {
        assert_eq!(tag("cors"), Some(TAG_CORS));
        assert_eq!(tag(""), Some(0));
        assert_eq!(tag("x"), None);
        let err = select("nope", 0).err().expect("unknown list");
        assert!(
            err.starts_with("unknown URL cheat sheet list \"nope\""),
            "{err}"
        );
        let cors: Vec<_> = select("all", TAG_CORS).expect("all").collect();
        assert!(!cors.is_empty());
        assert!(cors.iter().all(|p| p.tags & TAG_CORS != 0));
    }

    #[test]
    fn render_fills_slots_and_scheme() {
        let p = select("domain-allow-list-bypass", 0)
            .expect("list")
            .find(|p| p.payload == "<allowed>:@<attacker>")
            .expect("entry");
        assert_eq!(
            p.render(Some("evil.example"), Some("shop.example"), "https://"),
            "https://shop.example:@evil.example"
        );
        assert_eq!(p.render(None, None, ""), "<allowed>:@<attacker>");
    }
}
