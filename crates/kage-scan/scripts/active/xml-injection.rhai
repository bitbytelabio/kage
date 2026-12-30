// XML injection (CWE-91, SOAP too): markup in the value breaks the document the server
// builds (parser error) or is accepted as a second element with the same name.

fn error_markers() {
    [
        "(?i)XML (?:parsing|parse|syntax) error", "SAXParseException", "org\\.xml\\.sax", "XmlException",
        "System\\.Xml\\.", "(?i)not well-formed", "XMLSyntaxError", "lxml\\.etree",
        "xml\\.etree\\.ElementTree\\.ParseError", "(?i)mismatched tag", "simplexml_load_string\\(\\)",
        "DOMDocument::loadXML\\(\\)", "(?i)XML document structures must start and end within the same entity",
        "(?i)The element type \"[^\"]+\" must be terminated", "(?i)Opening and ending tag mismatch",
        "(?i)Premature end of data", "(?i)StartTag: invalid element name", "(?i)Unexpected end of file has occurred",
        "(?i)unclosed token", "nu\\.xom\\.ParsingException", "com\\.ctc\\.wstx\\.exc", "XML_ERR_",
        "javax\\.xml\\.(?:bind|stream|parsers)"
    ]
}

fn xml_error(body) {
    for re in error_markers() {
        let m = regex_find(re, body);
        if m != () {
            return m;
        }
    }
    ""
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if xml_error(base.body) != "" {
        return found;
    }
    let t = kg_token();
    let extra = kg_token();
    for p in kg_points(ex, 30) {
        let raw = p.kind == "xml";
        // An attribute value breaks on a quote; its well-formed control is the entity.
        let attr = raw && p.name.contains("/@");
        let bad_q = if attr { "\"" + t } else { "<" + t + ">]]>" };
        let good_q = if attr { "&quot;" + t } else { "<" + t + ">x</" + t + ">" };
        let bad = scan.probe(ex.id, p.id, p.value + bad_q, #{raw: raw});
        let e = xml_error(bad.body);
        if e != "" {
            let good = scan.probe(ex.id, p.id, p.value + good_q, #{raw: raw});
            if xml_error(good.body) == "" {
                found.push(kg_issue("xml-injection", "XML injection", "medium", "firm", p, bad,
                    "payload " + bad_q + " → " + kg_around(bad.body, e),
                    "Markup in the value reached the XML document the server builds: an unbalanced tag made its parser fail.",
                    "91", "Build XML with a serializer or DOM API, never by string concatenation, and validate the value against its schema."));
                continue;
            }
        }
        // Closing and reopening the element is accepted (a second element reaches the document).
        if p.kind != "xml" || p.name.contains("/@") {
            continue;
        }
        let seg = regex_find("[^/]+$", p.name);
        if seg == () {
            continue;
        }
        let q = regex_replace_all("\\[[0-9]+\\]$", seg, "");
        let m = scan.probe(ex.id, p.id, p.value + extra, #{raw: true});
        let a = scan.probe(ex.id, p.id, p.value + "</" + q + "><" + q + ">" + p.value + extra, #{raw: true});
        if kg_similar(a, m) >= 0.98 && kg_similar(base, m) < 0.95 {
            found.push(kg_issue("xml-injection", "XML injection (element override)", "medium", "tentative", p, a,
                "</" + q + "><" + q + ">… answered like the unmodified element",
                "Closing and reopening <" + q + "> in the value left the response unchanged, so the injected markup reaches the XML document as another element of the same name.",
                "91", "Build XML with a serializer or DOM API, never by string concatenation, and encode the value for its place."));
        }
    }
    found
}
