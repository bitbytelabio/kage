//! What kind of content an exchange carries, from its Content-Type or extension.

use std::iter;

use crate::url::{extension, path_query};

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

/// The class of a Content-Type (parameters ignored), or of the URL's extension when there is
/// none. Known types follow the `kage-mime` table, its aliases and `+suffix` rule, so a type is
/// the class of its nearest classified ancestor (`application/rss+xml` is XML, a DOCX is binary);
/// unknown types fall back to their RFC top-level type.
pub fn mime_class(ct: &str, url: &str) -> Mime {
    let essence = ct.split(';').next().unwrap_or_default().trim();
    let node = if essence.is_empty() {
        kage_mime::by_extension(extension(path_query(url).0))
    } else {
        kage_mime::lookup(essence)
    };
    let Some(m) = node else {
        if essence.is_empty() {
            return Mime::Unknown;
        }
        let top = essence.split('/').next().unwrap_or_default();
        return if top.eq_ignore_ascii_case("text") {
            Mime::OtherText
        } else if top.eq_ignore_ascii_case("image") {
            Mime::Images
        } else if top.eq_ignore_ascii_case("font") {
            Mime::Fonts
        } else {
            Mime::OtherBinary
        };
    };
    let is_a = |mime: &str| iter::successors(Some(m), |n| n.parent()).any(|n| n.is(mime));
    let kind = m.kind();
    if kind.is_image() {
        Mime::Images
    } else if is_a(kage_mime::TEXT_HTML_BASE) || is_a(kage_mime::APPLICATION_XHTML_XML) {
        Mime::Html
    } else if is_a(kage_mime::TEXT_JAVASCRIPT) {
        Mime::Script
    } else if is_a(kage_mime::APPLICATION_JSON) {
        Mime::Json
    } else if is_a(kage_mime::TEXT_XML_BASE) {
        Mime::Xml
    } else if is_a(kage_mime::TEXT_CSS) {
        Mime::Css
    } else if kind.is_font() {
        Mime::Fonts
    } else if kind.is_text() {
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
        assert_eq!(
            mime_class(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ""
            ),
            Mime::OtherBinary
        );
        assert_eq!(mime_class("", "https://a/app.wasm"), Mime::OtherBinary);
        assert_eq!(mime_class("", "https://a/x.htm"), Mime::Html);
        assert_eq!(mime_class("", "https://a/s.css"), Mime::Css);
        assert_eq!(mime_class("application/font-woff", ""), Mime::Fonts);
        assert_eq!(mime_class("application/vnd.api+json", ""), Mime::Json);
        assert_eq!(mime_class("application/rss+xml", ""), Mime::Xml);
        assert_eq!(mime_class("text/x-unknown", ""), Mime::OtherText);
        assert_eq!(mime_class("image/x-unknown", ""), Mime::Images);
        assert_eq!(
            mime_class("application/x-www-form-urlencoded", ""),
            Mime::OtherText
        );
        assert_eq!(mime_class("application/x-yaml", ""), Mime::OtherText);
        assert_eq!(mime_class("", "https://a/openapi.yml"), Mime::OtherText);
        assert_eq!(mime_class("", "https://a/app.js.map"), Mime::Json);
        assert_eq!(mime_class("application/graphql", ""), Mime::OtherText);
        assert_eq!(mime_class("", "https://a/site.webmanifest"), Mime::Json);
        assert_eq!(Mime::from_name("Images"), Some(Mime::Images));
        assert_eq!(Mime::from_name("font"), Some(Mime::Fonts));
        assert_eq!(Mime::from_name("nope"), None);
    }
}
