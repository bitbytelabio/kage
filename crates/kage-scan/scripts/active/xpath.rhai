// XPath injection (CWE-643): XPath syntax in the value makes an XPath expression fail, shown
// by the engine's error message.

fn markers() {
    [
        "XPathException", "MS.Internal.Xml.", "Unknown error in XPath", "org.apache.xpath.XPath",
        "A closing bracket expected in", "An operand in Union Expression does not produce a node-set",
        "Cannot convert expression to a number", "Document Axis does not allow any context Location Steps",
        "Empty Path Expression", "Empty Relative Location Path", "Empty Union Expression", "Expected ')' in",
        "Expected node test or name specification after axis operator", "Incompatible XPath key",
        "Incorrect Variable Binding", "libxml2 library function failed", "xmlsec library function",
        "A document must contain exactly one root element.", "Expression must evaluate to a node-set.",
        "Expected token ']'", "<p>msxml4.dll</font>", "<p>msxml3.dll</font>",
        "4005 Notes error: Query is not understandable", "SimpleXMLElement::xpath()",
        "xmlXPathEval: evaluation failed", "XPathEvalError", "javax.xml.xpath.XPathExpressionException"
    ]
}

fn marker(body) {
    for m in markers() {
        if body.contains(m) {
            return m;
        }
    }
    ""
}

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    if marker(base.body) != "" {
        return found;
    }
    for p in kg_points(ex, 30) {
        for q in kg_take(["'", "\"'", "<!--", "]]>"]) {
            let r = scan.probe(ex.id, p.id, p.value + q);
            let m = marker(r.body);
            if m != "" {
                found.push(kg_issue("xpath-injection", "XPath injection", "high", "firm", p, r,
                    "payload " + q + " → " + kg_around(r.body, m),
                    "XPath syntax in the value broke an XPath expression on the server and the engine's error came back.",
                    "643", "Escape values interpolated into XPath expressions (use variables and an XPath library that binds them), or select on a keyed lookup instead."));
                break;
            }
        }
    }
    found
}
