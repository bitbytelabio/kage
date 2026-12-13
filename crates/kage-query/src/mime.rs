//! What kind of content an exchange carries, from its Content-Type or extension.

use crate::url::{contains_ci, extension, path_query};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mime {
    Html,
    Script,
    Json,
    Xml,
    Css,
    Images,
    Fonts,
    OtherText,
    OtherBinary,
    /// No Content-Type and no telling extension; never filtered out.
    Unknown,
}

/// The MIME classes a filter panel lists, in order, with their labels.
pub const MIMES: [(Mime, &str); 9] = [
    (Mime::Html, "HTML"),
    (Mime::Script, "Script"),
    (Mime::Json, "JSON"),
    (Mime::Xml, "XML"),
    (Mime::Css, "CSS"),
    (Mime::Images, "Images"),
    (Mime::Fonts, "Fonts"),
    (Mime::OtherText, "Other text"),
    (Mime::OtherBinary, "Other binary"),
];

impl Mime {
    /// The `class:` value naming this class.
    pub fn name(self) -> &'static str {
        match self {
            Mime::Html => "html",
            Mime::Script => "script",
            Mime::Json => "json",
            Mime::Xml => "xml",
            Mime::Css => "css",
            Mime::Images => "image",
            Mime::Fonts => "font",
            Mime::OtherText => "text",
            Mime::OtherBinary => "binary",
            Mime::Unknown => "unknown",
        }
    }

    /// The class a `class:` value names (`images` and `fonts` too), ignoring case.
    pub fn from_name(name: &str) -> Option<Self> {
        const ALL: [Mime; 10] = [
            Mime::Html,
            Mime::Script,
            Mime::Json,
            Mime::Xml,
            Mime::Css,
            Mime::Images,
            Mime::Fonts,
            Mime::OtherText,
            Mime::OtherBinary,
            Mime::Unknown,
        ];
        if name.eq_ignore_ascii_case("images") {
            return Some(Mime::Images);
        }
        if name.eq_ignore_ascii_case("fonts") {
            return Some(Mime::Fonts);
        }
        ALL.into_iter()
            .find(|m| m.name().eq_ignore_ascii_case(name))
    }
}

fn starts_ci(hay: &str, prefix: &str) -> bool {
    hay.len() >= prefix.len()
        && hay.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub fn mime_class(ct: &str, url: &str) -> Mime {
    let ct = ct.split(';').next().unwrap_or_default().trim();
    if ct.is_empty() {
        let ext = extension(path_query(url).0);
        let is = |names: &[&str]| names.iter().any(|n| n.eq_ignore_ascii_case(ext));
        return if is(&["css"]) {
            Mime::Css
        } else if is(&[
            "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif",
        ]) {
            Mime::Images
        } else if is(&["woff", "woff2", "ttf", "otf", "eot"]) {
            Mime::Fonts
        } else if is(&["js", "mjs"]) {
            Mime::Script
        } else if is(&["json"]) {
            Mime::Json
        } else if is(&["html", "htm"]) {
            Mime::Html
        } else if is(&["xml"]) {
            Mime::Xml
        } else {
            Mime::Unknown
        };
    }
    if starts_ci(ct, "image/") {
        Mime::Images
    } else if starts_ci(ct, "text/html") || starts_ci(ct, "application/xhtml") {
        Mime::Html
    } else if contains_ci(ct, "javascript") || contains_ci(ct, "ecmascript") {
        Mime::Script
    } else if contains_ci(ct, "json") {
        Mime::Json
    } else if contains_ci(ct, "xml") {
        Mime::Xml
    } else if starts_ci(ct, "text/css") {
        Mime::Css
    } else if contains_ci(ct, "font") {
        Mime::Fonts
    } else if starts_ci(ct, "text/") {
        Mime::OtherText
    } else {
        Mime::OtherBinary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_classes() {
        assert_eq!(mime_class("text/html; charset=utf-8", ""), Mime::Html);
        assert_eq!(mime_class("Text/HTML", ""), Mime::Html);
        assert_eq!(mime_class("application/javascript", ""), Mime::Script);
        assert_eq!(mime_class("", "https://a/x.woff2"), Mime::Fonts);
        assert_eq!(mime_class("", "https://a/X.PNG"), Mime::Images);
        assert_eq!(mime_class("image/svg+xml", ""), Mime::Images);
        assert_eq!(
            mime_class("application/octet-stream", ""),
            Mime::OtherBinary
        );
        assert_eq!(mime_class("", "https://a/api"), Mime::Unknown);
        assert_eq!(Mime::from_name("Images"), Some(Mime::Images));
        assert_eq!(Mime::from_name("font"), Some(Mime::Fonts));
        assert_eq!(Mime::from_name("nope"), None);
    }
}
