//! [kage-charset] Port of jsdom/html-encoding-sniffer 7.0.0 `test/meta.mjs`, `test/bom.mjs`,
//! `test/xml.mjs` and `test/xml-declarations.mjs`. Left out: the JS argument-validation cases
//! (`rejects invalid byte limits`, every `assert.throws` of `xml.mjs`).

use kage_charset::Encoding;
use kage_charset::sniff::{SniffOptions, sniff};

/// The encoding name `sniff` reports.
fn name(input: &[u8], o: SniffOptions<'_>) -> Option<&'static str> {
    sniff(input, &o).map(Encoding::name)
}

fn enc(label: &str) -> &'static Encoding {
    Encoding::for_label(label.as_bytes()).expect("known label")
}

/// Each char of `s` as one byte (upstream's `Uint8Array.from(s, c => c.charCodeAt(0))`).
fn bytes(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("Latin-1 test text"))
        .collect()
}

/// `s` as UTF-16 code units, little- or big-endian.
fn utf16(s: &str, le: bool) -> Vec<u8> {
    s.encode_utf16()
        .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() })
        .collect()
}

fn html() -> SniffOptions<'static> {
    SniffOptions::HTML
}

fn xml() -> SniffOptions<'static> {
    SniffOptions::XML
}

fn mode(xml_mode: bool) -> SniffOptions<'static> {
    if xml_mode { xml() } else { html() }
}

fn with_default(o: SniffOptions<'static>, label: &str) -> SniffOptions<'static> {
    SniffOptions {
        default_encoding: Some(enc(label)),
        ..o
    }
}

fn with_transport<'a>(o: SniffOptions<'a>, label: &'a str) -> SniffOptions<'a> {
    SniffOptions {
        transport_label: Some(label.as_bytes()),
        ..o
    }
}

fn with_max(o: SniffOptions<'static>, max: Option<usize>) -> SniffOptions<'static> {
    SniffOptions {
        max_prescan_bytes: max,
        ..o
    }
}

// ------------------------------------------------------------------------------- meta.mjs

const META_CASES: &[(&str, &str, Option<&str>)] = &[
    (
        "charset immediately after another tag",
        r#"<head><meta charset="utf-8">"#,
        Some("UTF-8"),
    ),
    (
        "charset after a short comment",
        r#"<!--><meta charset="iso-8859-2">"#,
        Some("ISO-8859-2"),
    ),
    (
        "x-user-defined maps to windows-1252",
        r#"<meta charset="x-user-defined">"#,
        Some("windows-1252"),
    ),
    (
        "charset alias after script encodings",
        "<script src=\"script-utf8.js\" charset=\"UTF-8\"></script>
     <script src=\"script-iso88591.js\" charset=\"ISO-8859-1\"></script>
     <meta charset=\"koi8\">",
        Some("KOI8-R"),
    ),
    (
        "unquoted http-equiv after a commented-out declaration",
        "<!--<meta http-equiv=\"Content-Type\" content=\"text/html;charset=ISO-8859-8\">-->
     <meta http-equiv=Content-Type content=text/html;charset=ISO-8859-5>",
        Some("ISO-8859-5"),
    ),
    (
        "second charset substring in content",
        r#"<meta http-equiv=Content-Type content="text/html;charsetcharset=iso-8859-2">"#,
        Some("ISO-8859-2"),
    ),
    (
        "trailing space in content charset",
        r#"<meta http-equiv=Content-Type content="text/html;charset=iso-8859-2 ">"#,
        Some("ISO-8859-2"),
    ),
    (
        "quoted charset alias in content after script encodings",
        "<script src=\"script-utf8.js\" charset=\"UTF-8\"></script>
     <script src=\"script-iso88591.js\" charset=\"ISO-8859-1\"></script>
     <meta http-equiv=\"content-type\" content=\"text/html;charset='tis-620'\">",
        Some("windows-874"),
    ),
    (
        "truncated charset followed by a valid declaration",
        r#"<meta http-equiv=Content-Type content="text/html; charset"><meta charset="utf-8">"#,
        Some("UTF-8"),
    ),
    (
        "truncated charset and space followed by a valid declaration",
        r#"<meta http-equiv=Content-Type content="text/html; charset "><meta charset="utf-8">"#,
        Some("UTF-8"),
    ),
    (
        "truncated charset and equals followed by a valid declaration",
        r#"<meta http-equiv=Content-Type content="text/html; charset="><meta charset="utf-8">"#,
        Some("UTF-8"),
    ),
    (
        "truncated charset, equals, and space followed by a valid declaration",
        r#"<meta http-equiv=Content-Type content="text/html; charset= "><meta charset="utf-8">"#,
        Some("UTF-8"),
    ),
    (
        "UTF-16 maps to UTF-8",
        r#"<meta charset="utf-16">"#,
        Some("UTF-8"),
    ),
    (
        "UTF-16LE maps to UTF-8",
        r#"<meta charset="utf-16le">"#,
        Some("UTF-8"),
    ),
    (
        "UTF-16BE maps to UTF-8",
        r#"<meta charset="utf-16be">"#,
        Some("UTF-8"),
    ),
    (
        "first http-equiv attribute wins",
        r#"<meta http-equiv=refresh http-equiv=Content-Type content="text/html;charset=iso-8859-2">"#,
        None,
    ),
    (
        "truncated charset",
        r#"<meta http-equiv=Content-Type content="text/html; charset">"#,
        None,
    ),
    (
        "truncated charset and space",
        r#"<meta http-equiv=Content-Type content="text/html; charset ">"#,
        None,
    ),
    (
        "truncated charset and equals",
        r#"<meta http-equiv=Content-Type content="text/html; charset=">"#,
        None,
    ),
    (
        "truncated charset, equals, and space",
        r#"<meta http-equiv=Content-Type content="text/html; charset= ">"#,
        None,
    ),
    (
        "script encodings are ignored",
        "<script src=\"script-utf8.js\" charset=\"UTF-8\"></script>
     <script src=\"script-iso88591.js\" charset=\"ISO-8859-1\"></script>
     <p>\u{A9}</p>",
        None,
    ),
];

#[test]
fn html_meta_declarations() {
    for &(case, source, encoding) in META_CASES {
        let input = bytes(source);
        assert_eq!(
            name(&input, html()),
            Some(encoding.unwrap_or("windows-1252")),
            "{case}: no options"
        );
        assert_eq!(
            name(
                &input,
                with_default(with_transport(html(), "windows-1251"), "ISO-8859-16")
            ),
            Some("windows-1251"),
            "{case}: transport"
        );
        assert_eq!(
            name(&input, with_default(html(), "ISO-8859-16")),
            Some(encoding.unwrap_or("ISO-8859-16")),
            "{case}: default"
        );
    }
}

#[test]
fn html_meta_declaration_boundaries() {
    let x1024 = "x".repeat(1024);
    for (case, source, expected, expected_with_default) in [
        (
            "charset without a closing > at EOF",
            r#"<meta charset="windows-1253""#.to_owned(),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "charset followed by an unfinished attribute at EOF",
            r#"<meta charset="windows-1253" unfinished=""#.to_owned(),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "http-equiv without a closing > at EOF",
            r#"<meta http-equiv="content-type" content="text/html;charset=windows-1253""#
                .to_owned(),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "content before http-equiv without a closing > at EOF",
            r#"<meta content="text/html;charset=windows-1253" http-equiv="content-type""#
                .to_owned(),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "charset with a closing > at byte offset 1023",
            format!("{:<1023}>", r#"<meta charset="windows-1253""#),
            "windows-1253",
            "windows-1253",
        ),
        (
            "charset with a closing > at byte offset 1024",
            format!("{:<1024}>", r#"<meta charset="windows-1253""#),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "http-equiv with a closing > at byte offset 1023",
            format!(
                "{:<1023}>",
                r#"<meta http-equiv="content-type" content="text/html;charset=windows-1253""#
            ),
            "windows-1253",
            "windows-1253",
        ),
        (
            "http-equiv with a closing > at byte offset 1024",
            format!(
                "{:<1024}>",
                r#"<meta http-equiv="content-type" content="text/html;charset=windows-1253""#
            ),
            "windows-1252",
            "ISO-8859-16",
        ),
        (
            "charset followed by an attribute extending beyond the prescan limit",
            format!(r#"<meta charset="windows-1253" unfinished="{x1024}">"#),
            "windows-1252",
            "ISO-8859-16",
        ),
    ] {
        let input = bytes(&source);
        assert_eq!(name(&input, html()), Some(expected), "{case}");
        assert_eq!(
            name(&input, with_default(html(), "ISO-8859-16")),
            Some(expected_with_default),
            "{case}: default"
        );
    }
}

#[test]
fn configurable_html_meta_prescan() {
    for (case, declaration) in [
        ("charset", r#"<meta charset="windows-1253">"#),
        (
            "http-equiv",
            r#"<meta http-equiv="content-type" content="text/html;charset=windows-1253">"#,
        ),
    ] {
        let late_input = format!("{declaration:>2048}").into_bytes();
        // Byte limit and expected encoding for a declaration ending at byte offset 2047;
        // upstream's `undefined` is the 1024 default.
        for (max, expected) in [
            (Some(1024), "windows-1252"),
            (Some(2047), "windows-1252"),
            (Some(2048), "windows-1253"),
            (Some(4096), "windows-1253"),
            (None, "windows-1253"),
        ] {
            assert_eq!(
                name(&late_input, with_max(html(), max)),
                Some(expected),
                "{case}: late, max {max:?}"
            );
        }
        assert_eq!(
            name(&late_input, html()),
            Some("windows-1252"),
            "{case}: late, default max"
        );

        let early_input = declaration.as_bytes();
        for (max, expected) in [
            (0, "windows-1252"),
            (1, "windows-1252"),
            (early_input.len() - 1, "windows-1252"),
            (early_input.len(), "windows-1253"),
        ] {
            assert_eq!(
                name(early_input, with_max(html(), Some(max))),
                Some(expected),
                "{case}: early, max {max}"
            );
        }
    }

    // Uses the custom default when meta scanning is disabled.
    let input = br#"<meta charset="windows-1253">"#;
    assert_eq!(
        name(input, with_default(with_max(html(), Some(0)), "KOI8-U")),
        Some("KOI8-U")
    );

    // Uses the transport encoding before a late meta declaration.
    let input = format!("{:>2048}", r#"<meta charset="windows-1253">"#).into_bytes();
    assert_eq!(
        name(&input, with_transport(with_max(html(), None), "ISO-8859-2")),
        Some("ISO-8859-2")
    );

    // Requires a closing > even when scanning the entire input.
    let input = format!("{:>2048}", r#"<meta charset="windows-1253""#).into_bytes();
    assert_eq!(name(&input, with_max(html(), None)), Some("windows-1252"));

    // Stops at the custom limit while reading a later attribute.
    let input = format!(
        r#"<meta charset="windows-1253" title="{}">"#,
        "x".repeat(2048)
    );
    assert_eq!(
        name(input.as_bytes(), with_max(html(), Some(2048))),
        Some("windows-1252")
    );
    assert_eq!(
        name(input.as_bytes(), with_max(html(), None)),
        Some("windows-1253")
    );

    // Measures the limit from the start of a view.
    let source = format!("{:>2048}", r#"<meta charset="windows-1253">"#);
    let whole = format!("junk{source}junk").into_bytes();
    let view = &whole[4..whole.len() - 4];
    assert_eq!(
        name(view, with_max(html(), Some(2047))),
        Some("windows-1252")
    );
    assert_eq!(
        name(view, with_max(html(), Some(2048))),
        Some("windows-1253")
    );

    // Does not read beyond a view with an unlimited scan.
    let whole = br#"<meta charset="windows-1253">"#;
    let view = &whole[..whole.len() - 1];
    assert_eq!(name(view, with_max(html(), None)), Some("windows-1252"));
}

// -------------------------------------------------------------------------------- bom.mjs

/// Encoding, BOM and content of each BOM case.
fn bom_cases() -> [(&'static str, &'static [u8], Vec<u8>); 3] {
    let source = "<meta charset=\"ISO-8859-4\"><p>©</p>";
    [
        ("UTF-8", &[0xef, 0xbb, 0xbf], source.as_bytes().to_vec()),
        ("UTF-16LE", &[0xff, 0xfe], utf16(source, true)),
        ("UTF-16BE", &[0xfe, 0xff], utf16(source, false)),
    ]
}

#[test]
fn bom_detection() {
    for xml_mode in [false, true] {
        for (encoding, bom, content) in bom_cases() {
            let input = [bom, &content].concat();
            assert_eq!(
                name(&input, mode(xml_mode)),
                Some(encoding),
                "xml {xml_mode}: {encoding}"
            );
            let default = if xml_mode { "ISO-8859-1" } else { "UTF-16LE" };
            assert_eq!(
                name(
                    &input,
                    with_default(with_transport(mode(xml_mode), "windows-1252"), default)
                ),
                Some(encoding),
                "xml {xml_mode}: {encoding} before transport and default"
            );
        }
    }
}

#[test]
fn html_bom_detection_with_meta_scanning_disabled() {
    for (encoding, bom, content) in bom_cases() {
        let input = [bom, &content].concat();
        assert_eq!(
            name(&input, with_max(html(), Some(0))),
            Some(encoding),
            "{encoding}"
        );
    }
}

#[test]
fn utf32_boms_in_xml() {
    let be = [0x00, 0x00, 0xfe, 0xff, 0x3c, 0x3f, 0x78, 0x6d, 0x6c];
    assert_eq!(name(&be, xml()), Some("UTF-8"));
    let le = [0xff, 0xfe, 0x00, 0x00, 0x3c, 0x3f, 0x78, 0x6d, 0x6c];
    assert_eq!(name(&le, xml()), Some("UTF-16LE"));
    assert_eq!(name(&be, with_transport(xml(), "KOI8-R")), Some("KOI8-R"));
}

// -------------------------------------------------------------------------------- xml.mjs

#[test]
fn xml_ignores_meta_declarations() {
    let input = bytes(r#"<meta charset="koi8">"#);
    assert_eq!(name(&input, xml()), Some("UTF-8"));
    assert_eq!(
        name(&input, with_transport(xml(), "ISO-8859-2")),
        Some("ISO-8859-2")
    );
    assert_eq!(
        name(&input, with_default(xml(), "windows-1252")),
        Some("windows-1252")
    );
}

#[test]
fn xml_default_encoding() {
    let input = bytes(
        "<script src=\"script-utf8.js\" charset=\"UTF-8\"></script>
                  <script src=\"script-iso88591.js\" charset=\"ISO-8859-1\"></script>
                  <p>\u{A9}</p>",
    );
    assert_eq!(name(&input, xml()), Some("UTF-8"));
    // [kage-charset] The default is an encoding, not a label kept as typed: `ISO-8859-1` names
    // windows-1252 (upstream returns the string it was given).
    assert_eq!(
        name(&input, with_default(xml(), "ISO-8859-1")),
        Some("windows-1252")
    );
}

#[test]
fn xml_treats_an_omitted_max_as_omitted() {
    let input = bytes(r#"<?xml encoding="windows-1251"?>"#);
    assert_eq!(name(&input, with_max(xml(), None)), Some("windows-1251"));
}

// ------------------------------------------------------------------- xml-declarations.mjs

/// Test name, input, expected HTML encoding, expected XML encoding, and expected encoding in
/// either mode with a KOI8-U default.
const DECLARATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "ordinary declaration",
        r#"<?xml version="1.0" encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "single quotes",
        "<?xml version='1.0' encoding='windows-1251'?>",
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "encoding alias",
        r#"<?xml encoding="cp1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "case-insensitive label",
        r#"<?xml encoding="WiNdOwS-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "no version",
        r#"<?xml encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "no space or question mark",
        r#"<?xmlencoding="windows-1251">"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "extra letter",
        r#"<?xmla encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "processing instruction without version",
        r#"<?xmlfoo encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "processing instruction with version",
        r#"<?xmlfoo version="1.0" encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "processing instruction without equals signs",
        r#"<?xmlfoo version "1.0" encoding "windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "processing instruction with encoding after >",
        r#"<?xmlfoo version="1.0" > encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "extra less-than sign",
        r#"<?xml< encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "uppercase version",
        r#"<?xml VERSION="1.0" encoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "encoding inside another name",
        r#"<?xml otherencoding="windows-1251"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "encoding inside another value",
        r#"<?xml version='encoding="windows-1251"'?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "meta inside declaration",
        r#"<?xml <meta charset="windows-1253" encoding="windows-1251">"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "first declaration wins",
        r#"<?xml encoding="windows-1251"?><?xml encoding="windows-1253"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "first encoding wins",
        r#"<?xml encoding="windows-1251" encoding="windows-1253"?>"#,
        "windows-1251",
        "windows-1251",
        "windows-1251",
    ),
    (
        "user-defined is preserved",
        r#"<?xml encoding="x-user-defined"?>"#,
        "x-user-defined",
        "x-user-defined",
        "x-user-defined",
    ),
    (
        "replacement is preserved",
        r#"<?xml encoding="csiso2022kr"?>"#,
        "replacement",
        "replacement",
        "replacement",
    ),
    (
        "uppercase XML",
        r#"<?XML encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "uppercase encoding",
        r#"<?xml ENCODING="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "leading space",
        r#" <?xml encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "leading comment",
        r#"<!-- --><?xml encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "missing greater-than sign",
        r#"<?xml encoding="windows-1251"?"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "encoding after declaration",
        r#"<?xml>encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "quote after declaration",
        r#"<?xml encoding="windows-1251>""#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "empty label",
        r#"<?xml encoding=""?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "unknown label",
        r#"<?xml encoding="unknown"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "unsupported UTF-32",
        r#"<?xml encoding="UTF-32"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "unsupported UTF-7",
        r#"<?xml encoding="UTF-7"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "no quotes",
        "<?xml encoding=windows-1251?>",
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "unmatched quotes",
        "<?xml encoding=\"windows-1251'?>",
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "no equals sign",
        r#"<?xml encoding "windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "repeated encoding substring",
        r#"<?xml encodingencoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "encoding instead of quote",
        r#"<?xml encoding=encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "invalid first encoding",
        r#"<?xml encoding="unknown" encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
    (
        "malformed first encoding",
        r#"<?xml encoding! encoding="windows-1251"?>"#,
        "windows-1252",
        "UTF-8",
        "KOI8-U",
    ),
];

#[test]
fn xml_declarations() {
    for &(case, source, expected_html, expected_xml, expected_with_default) in DECLARATIONS {
        let input = bytes(source);
        assert_eq!(name(&input, html()), Some(expected_html), "{case}: html");
        assert_eq!(name(&input, xml()), Some(expected_xml), "{case}: xml");
        assert_eq!(
            name(&input, with_default(html(), "KOI8-U")),
            Some(expected_with_default),
            "{case}: html default"
        );
        assert_eq!(
            name(&input, with_default(xml(), "KOI8-U")),
            Some(expected_with_default),
            "{case}: xml default"
        );
    }
}

#[test]
fn xml_declaration_whitespace_and_label_bytes() {
    for xml_mode in [false, true] {
        let koi = with_default(mode(xml_mode), "KOI8-U");
        for c in 0..=0x20u8 {
            let ch = char::from(c);
            let input = bytes(&format!(r#"<?xml encoding{ch}={ch}"windows-1251"?>"#));
            assert_eq!(
                name(&input, mode(xml_mode)),
                Some("windows-1251"),
                "xml {xml_mode}: byte {c} around ="
            );
            for label in [
                format!("{ch}windows-1251"),
                format!("windows{ch}-1251"),
                format!("windows-1251{ch}"),
            ] {
                let input = bytes(&format!(r#"<?xml encoding="{label}"?>"#));
                assert_eq!(
                    name(&input, koi),
                    Some("KOI8-U"),
                    "xml {xml_mode}: byte {c} in label"
                );
            }
        }

        // DEL and high bytes are not whitespace around the equals sign.
        for c in 0x7f..=0xffu8 {
            let ch = char::from(c);
            for source in [
                format!(r#"<?xmlfoo encoding{ch}="windows-1251"?>"#),
                format!(r#"<?xmlfoo encoding={ch}"windows-1251"?>"#),
            ] {
                assert_eq!(
                    name(&bytes(&source), koi),
                    Some("KOI8-U"),
                    "xml {xml_mode}: byte {c:#x} in {source:?}"
                );
            }
            // DEL and high bytes are rejected anywhere in the label.
            for label in [
                format!("{ch}windows-1251"),
                format!("windows{ch}-1251"),
                format!("windows-1251{ch}"),
            ] {
                let input = bytes(&format!(r#"<?xml encoding="{label}"?>"#));
                assert_eq!(
                    name(&input, koi),
                    Some("KOI8-U"),
                    "xml {xml_mode}: label {label:?}"
                );
            }
        }
    }
}

#[test]
fn xml_declaration_views_prefixes_transport_and_bom() {
    for xml_mode in [false, true] {
        let o = mode(xml_mode);
        let koi = with_default(o, "KOI8-U");

        // Respects the offset and length of a view.
        let whole = bytes(r#"junk<?xml encoding="windows-1251"?>junk"#);
        assert_eq!(
            name(&whole[4..whole.len() - 4], o),
            Some("windows-1251"),
            "xml {xml_mode}"
        );
        assert_eq!(
            name(&whole[4..whole.len() - 5], koi),
            Some("KOI8-U"),
            "xml {xml_mode}"
        );

        // Falls back for every truncated prefix of a declaration.
        let input = bytes(r#"<?xml version="1.0" encoding="windows-1251"?>"#);
        for length in 0..input.len() {
            assert_eq!(
                name(&input[..length], koi),
                Some("KOI8-U"),
                "xml {xml_mode}: {length} bytes"
            );
        }

        let decl = bytes(r#"<?xml encoding="windows-1251"?>"#);
        // Uses the transport encoding before the declaration.
        assert_eq!(
            name(&decl, with_transport(o, "csisolatingreek")),
            Some("ISO-8859-7"),
            "xml {xml_mode}"
        );
        // Ignores an unknown transport encoding.
        assert_eq!(
            name(&decl, with_transport(o, "unknown")),
            Some("windows-1251"),
            "xml {xml_mode}"
        );
        // Uses a BOM before the transport encoding and declaration.
        let with_bom = [&[0xef, 0xbb, 0xbf][..], &decl].concat();
        assert_eq!(
            name(&with_bom, with_transport(o, "windows-1253")),
            Some("UTF-8"),
            "xml {xml_mode}"
        );
        // Recognizes a BOM even when fewer than eight bytes are available.
        for (encoding, bom) in [
            ("UTF-8", &[0xef, 0xbb, 0xbf][..]),
            ("UTF-16LE", &[0xff, 0xfe]),
            ("UTF-16BE", &[0xfe, 0xff]),
        ] {
            assert_eq!(
                name(bom, with_transport(o, "windows-1251")),
                Some(encoding),
                "xml {xml_mode}: {encoding}"
            );
        }

        // Only honors meta and http-equiv declarations in HTML.
        let meta = bytes(r#"<?xml encoding="windows-1251"?><meta charset="windows-1253">"#);
        let want = if xml_mode {
            "windows-1251"
        } else {
            "windows-1253"
        };
        assert_eq!(name(&meta, o), Some(want), "xml {xml_mode}: meta");
        let equiv = bytes(
            "<?xml encoding=\"windows-1251\"?>
        <meta http-equiv=\"content-type\" content=\"text/html;charset=windows-1253\">",
        );
        assert_eq!(name(&equiv, o), Some(want), "xml {xml_mode}: http-equiv");
    }
}

#[test]
fn xml_declaration_of_utf16_reads_as_utf8() {
    for xml_mode in [false, true] {
        let o = mode(xml_mode);
        for (label, encoding) in [
            ("UTF-16", "UTF-16LE"),
            ("UTF-16LE", "UTF-16LE"),
            ("UTF-16BE", "UTF-16BE"),
            ("unicode", "UTF-16LE"),
            ("unicodefffe", "UTF-16BE"),
            ("csUnicode", "UTF-16LE"),
        ] {
            // Decodes an ASCII declaration of the label as UTF-8.
            let source = format!(r#"<?xml version="1.0" encoding="{label}"?><p>日本語</p>"#);
            let sniffed = sniff(source.as_bytes(), &o).expect("encoding");
            assert_eq!(sniffed.name(), "UTF-8", "xml {xml_mode}: {label}");
            assert_eq!(
                sniffed.decode_without_bom_handling(source.as_bytes()).0,
                source
            );
            // Preserves the label from the transport layer.
            for input in [Vec::new(), bytes(r#"<?xml encoding="windows-1251"?>"#)] {
                assert_eq!(
                    name(&input, with_transport(o, label)),
                    Some(encoding),
                    "xml {xml_mode}: transport {label}"
                );
            }
        }
    }
}

#[test]
fn utf16_signatures() {
    for xml_mode in [false, true] {
        let o = mode(xml_mode);
        let koi = with_default(o, "KOI8-U");
        let meta = bytes(r#"><meta charset="windows-1253">"#);
        for (encoding, signature, le) in [
            ("UTF-16LE", [0x3c, 0, 0x3f, 0, 0x78, 0], true),
            ("UTF-16BE", [0, 0x3c, 0, 0x3f, 0, 0x78], false),
        ] {
            let case = format!("xml {xml_mode}: {encoding}");
            // Detected before meta declarations.
            let input = [&signature[..], &meta].concat();
            assert_eq!(name(&input, o), Some(encoding), "{case}");
            assert_eq!(
                name(&input, with_transport(o, "utf8")),
                Some("UTF-8"),
                "{case}"
            );

            // Needs 8 (XML) or 6 (HTML) bytes.
            let padded = [&signature[..], &[0, 0]].concat();
            let need = if xml_mode { 8 } else { 6 };
            for length in 0..=padded.len() {
                let want = if length >= need { encoding } else { "KOI8-U" };
                assert_eq!(
                    name(&padded[..length], koi),
                    Some(want),
                    "{case}: {length} bytes"
                );
            }

            // All six bytes must match.
            for i in 0..signature.len() {
                let mut input = padded.clone();
                input[i] ^= 0x80;
                assert_eq!(name(&input, koi), Some("KOI8-U"), "{case}: byte {i}");
            }

            // The x must be lowercase.
            let mut input = [&signature[..], &meta].concat();
            let x = signature.iter().position(|&b| b == 0x78).expect("x");
            input[x] = 0x58;
            let want = if xml_mode { "KOI8-U" } else { "windows-1253" };
            assert_eq!(name(&input, koi), Some(want), "{case}: uppercase X");

            // `<?` alone is no signature.
            let input = [&signature[..4], &meta].concat();
            assert_eq!(name(&input, koi), Some(want), "{case}: only <?");

            // A BOM comes first.
            let input = [&[0xef, 0xbb, 0xbf][..], &signature, &[0, 0]].concat();
            assert_eq!(
                name(&input, with_transport(o, "windows-1251")),
                Some("UTF-8"),
                "{case}: BOM"
            );

            // Only at the start.
            let input = [&[0x20][..], &signature].concat();
            assert_eq!(name(&input, koi), Some("KOI8-U"), "{case}: not at start");

            // Decodes a complete document without a BOM.
            let source = format!(r#"<?xml version="1.0" encoding="{encoding}"?><p>日本語</p>"#);
            let input = utf16(&source, le);
            let sniffed = sniff(&input, &o).expect("encoding");
            assert_eq!(sniffed.name(), encoding, "{case}: document");
            assert_eq!(sniffed.decode_without_bom_handling(&input).0, source);
        }
    }
}

#[test]
fn xml_declaration_legacy_text_and_long_declarations() {
    for xml_mode in [false, true] {
        let o = mode(xml_mode);
        let koi = with_default(o, "KOI8-U");

        // Decodes non-ASCII text using the declared legacy encoding.
        let input = bytes("<?xml version=\"1.0\" encoding=\"windows-1251\"?><p>\u{C0}</p>");
        let encoding = sniff(&input, &o).expect("encoding");
        assert_eq!(encoding.name(), "windows-1251");
        assert_eq!(
            encoding.decode_without_bom_handling(&input).0,
            "<?xml version=\"1.0\" encoding=\"windows-1251\"?><p>А</p>"
        );

        let decl = r#"<?xml encoding="windows-1251"?>"#;
        for length in [1023, 1024, 1025, 4096] {
            for before in [true, false] {
                for trailing in [0, 8192] {
                    let padding = " ".repeat(length - decl.len());
                    let declaration = if before {
                        format!(r#"<?xml {padding}encoding="windows-1251"?>"#)
                    } else {
                        format!(r#"<?xml encoding="windows-1251"{padding}?>"#)
                    };
                    assert_eq!(declaration.len(), length);
                    let input = [declaration.as_bytes(), &vec![0; trailing]].concat();
                    assert_eq!(
                        name(&input, koi),
                        Some("windows-1251"),
                        "xml {xml_mode}: {length} bytes, before {before}, {trailing} trailing"
                    );
                }
            }
        }

        // Still requires the closing > in a long declaration.
        let input = format!(r#"<?xml encoding="windows-1251"{}?>"#, " ".repeat(4096));
        assert_eq!(
            name(&input.as_bytes()[..input.len() - 1], koi),
            Some("KOI8-U")
        );

        // Does not search beyond the first > in a long declaration.
        let input = format!(r#"<?xml {}>encoding="windows-1251"?>"#, " ".repeat(4096));
        assert_eq!(name(input.as_bytes(), koi), Some("KOI8-U"));
    }
}

#[test]
fn html_prescan_falls_back_to_an_xml_declaration() {
    // Does not limit XML declarations to the prescan limit.
    let input = format!(r#"<?xml {}encoding="windows-1251"?>"#, " ".repeat(4096));
    for max in [Some(0), Some(16), None] {
        assert_eq!(
            name(input.as_bytes(), with_max(html(), max)),
            Some("windows-1251"),
            "max {max:?}"
        );
    }

    // Detects the UTF-16 signatures when meta scanning is disabled.
    for (encoding, signature) in [
        ("UTF-16LE", [0x3c, 0, 0x3f, 0, 0x78, 0]),
        ("UTF-16BE", [0, 0x3c, 0, 0x3f, 0, 0x78]),
    ] {
        assert_eq!(name(&signature, with_max(html(), Some(0))), Some(encoding));
    }

    let decl = r#"<?xml encoding="windows-1251"?>"#;
    let meta = r#"<meta charset="windows-1253">"#;

    // A late meta declaration wins when the limit is extended.
    let input = format!("{decl}{}{meta}", " ".repeat(1024));
    assert_eq!(
        name(input.as_bytes(), with_max(html(), Some(1024))),
        Some("windows-1251")
    );
    assert_eq!(
        name(input.as_bytes(), with_max(html(), Some(2048))),
        Some("windows-1253")
    );

    let long_attr = format!(r#"<meta charset="windows-1253" {}>"#, " ".repeat(1024));
    for suffix in [
        r#"<meta charset="unknown">"#,
        r#"<meta content="text/html;charset=windows-1253">"#,
        r#"<!-- <meta charset="windows-1253">"#,
        r#"<div title=""#,
        r#"<meta charset=""#,
        r#"<meta charset="windows-1253""#,
        r#"<meta charset="windows-1253" unfinished=""#,
        long_attr.as_str(),
    ] {
        let input = format!("{decl}{suffix}");
        assert_eq!(
            name(input.as_bytes(), html()),
            Some("windows-1251"),
            "falls back after {suffix:.70}"
        );
    }

    // Meta declarations beyond the prescan limit are not honored.
    let input = format!("{decl}{}{meta}", " ".repeat(1024));
    assert_eq!(name(input.as_bytes(), html()), Some("windows-1251"));

    // The meta prescan does not extend to the end of a long XML declaration.
    let input = format!(
        r#"<?xml {}encoding="windows-1251"?>{meta}"#,
        " ".repeat(4096)
    );
    assert_eq!(name(input.as_bytes(), html()), Some("windows-1251"));

    // A meta declaration ending at byte 1024 is read, one ending at 1025 is not.
    for length in [1024, 1025] {
        let padding = " ".repeat(length - decl.len() - meta.len());
        let input = format!("{decl}{padding}{meta}");
        let want = if length == 1024 {
            "windows-1253"
        } else {
            "windows-1251"
        };
        assert_eq!(name(input.as_bytes(), html()), Some(want), "{length}");
    }
}
