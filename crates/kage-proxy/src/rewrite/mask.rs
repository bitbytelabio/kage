//! Values that sensitive rules put into a message are sent, never stored: what is recorded of
//! the message has [`MASK`] in their place.

use std::collections::BTreeSet;

use http::Uri;
use http::uri::{Authority, Parts, PathAndQuery};
use kage_rewrite::{FIELD_RESPONSE, FIELD_TARGET};

use crate::store::{RequestView, ResponseView};

/// Stands for a value a sensitive rule wrote.
pub const MASK: &str = "<sensitive>";
/// [`MASK`] as the path of a URL.
pub(crate) const MASK_PATH: &str = "/%3Csensitive%3E";
/// [`MASK`] as the host of a URL.
pub(crate) const MASK_HOST: &str = "sensitive.invalid";

/// The fields of one message that hold such values ([`kage_rewrite::ApplyResult::tainted`]).
pub(crate) type Tainted = BTreeSet<String>;

pub(crate) fn header_tainted(t: &Tainted, name: &str) -> bool {
    t.iter()
        .filter_map(|f| f.strip_prefix("header:"))
        .any(|f| f.eq_ignore_ascii_case(name))
}

/// The field lines of a stored head with the tainted values masked.
fn mask_fields(out: &mut String, fields: &str, t: &Tainted) {
    for line in fields.lines() {
        let name = line.split(':').next().unwrap_or_default();
        out.push_str(name);
        if header_tainted(t, name) {
            out.push_str(": ");
            out.push_str(MASK);
        } else if name.eq_ignore_ascii_case("Host") && t.contains(FIELD_TARGET) {
            out.push_str(": ");
            out.push_str(MASK_HOST);
        } else {
            out.push_str(&line[name.len()..]);
        }
        out.push('\n');
    }
}

pub(crate) fn mask_request(v: &mut RequestView, t: &Tainted) {
    if t.contains("method") {
        MASK.clone_into(&mut v.method);
    }
    v.url = v.url.take().map(|url| mask_url(url, t));
    let (line, fields) = v.head.split_once('\n').unwrap_or((&v.head, ""));
    let mut head = if t.contains("method") || t.contains("url") {
        let target = v.url.as_ref().map_or("/", kage_rewrite::request_uri);
        let proto = line.rsplit(' ').next().unwrap_or_default();
        format!("{} {target} {proto}", v.method)
    } else {
        line.to_owned()
    };
    head.push('\n');
    mask_fields(&mut head, fields, t);
    v.head = head;
    if t.contains("body") {
        v.body = MASK.as_bytes().to_vec();
    }
}

pub(crate) fn mask_url(url: Uri, t: &Tainted) -> Uri {
    let mut parts: Parts = url.into_parts();
    if t.contains("url") {
        parts.path_and_query = Some(PathAndQuery::from_static(MASK_PATH));
    }
    if t.contains(FIELD_TARGET) {
        parts.authority = Some(Authority::from_static(MASK_HOST));
    }
    // INFALLIBLE: a URL that had an authority still has a scheme and a path.
    Uri::from_parts(parts).unwrap_or_default()
}

pub(crate) fn mask_response(v: &mut ResponseView, t: &Tainted) {
    let answer = t.contains(FIELD_RESPONSE);
    let (line, fields) = v.head.split_once('\n').unwrap_or((&v.head, ""));
    let mut head = if answer || t.contains("status") {
        v.status = 0;
        format!("HTTP {MASK}")
    } else {
        line.to_owned()
    };
    head.push('\n');
    if !answer {
        mask_fields(&mut head, fields, t);
    }
    v.head = head;
    if answer || t.contains("body") {
        v.body = MASK.as_bytes().to_vec();
    }
}
