//! WSDL 1.1 import: one SOAP POST per operation of the first SOAP binding, with the
//! `SOAPAction` of the binding and a body element per input message (document/literal: the
//! part's element with its direct child elements from the schema; rpc: the operation name
//! with one child per part). Requests go to the service address unless `base_url` is set.

use std::collections::HashMap;

use super::{Op, OpResult, SpecImportOptions, is_absolute_http, op_budget, op_error};

/// Child elements rendered per schema element.
const MAX_CHILDREN: usize = 100;
/// Open elements tracked (deeper ones are not part of any WSDL construct read here).
const MAX_NESTING: usize = 64;
use crate::error::SpecError;

/// One tag of an XML document.
#[derive(Debug)]
struct Tag {
    qname: String,
    /// Local name (prefix dropped).
    local: String,
    attrs: Vec<(String, String)>,
    start: bool,
    end: bool,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn local(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The tags of `xml` in order; comments, processing instructions, CDATA and DOCTYPE skipped.
fn tags(xml: &str) -> Vec<Tag> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        let skip_to = |rest: &str, end: &str| rest.find(end).map_or(rest.len(), |j| j + end.len());
        if rest.starts_with("<!--") {
            rest = &rest[skip_to(rest, "-->")..];
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            rest = &rest[skip_to(rest, "]]>")..];
            continue;
        }
        if rest.starts_with("<?") {
            rest = &rest[skip_to(rest, "?>")..];
            continue;
        }
        if rest.starts_with("<!") {
            rest = &rest[skip_to(rest, ">")..];
            continue;
        }
        // Find the closing `>` outside attribute quotes.
        let b = rest.as_bytes();
        let mut j = 1;
        let mut quote = 0u8;
        while j < b.len() {
            match b[j] {
                q @ (b'"' | b'\'') if quote == 0 => quote = q,
                q if q == quote => quote = 0,
                b'>' if quote == 0 => break,
                _ => {}
            }
            j += 1;
        }
        let inner = &rest[1..j.min(rest.len())];
        rest = &rest[(j + 1).min(rest.len())..];
        let closing = inner.starts_with('/');
        let inner = inner.trim_start_matches('/');
        let self_closing = inner.ends_with('/');
        let inner = inner.trim_end_matches('/');
        let name_end = inner
            .find(|c: char| c.is_whitespace())
            .unwrap_or(inner.len());
        let name = &inner[..name_end];
        let mut attrs = Vec::new();
        let mut a = &inner[name_end..];
        while let Some(eq) = a.find('=') {
            let key = a[..eq].trim().to_owned();
            let after = a[eq + 1..].trim_start();
            let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                break;
            };
            let Some(close) = after[1..].find(q) else {
                break;
            };
            attrs.push((key, unescape(&after[1..1 + close])));
            a = &after[close + 2..];
        }
        out.push(Tag {
            qname: name.to_owned(),
            local: local(name).to_owned(),
            attrs,
            start: !closing,
            end: closing || self_closing,
        });
    }
    out
}

#[derive(Debug, Default)]
struct Wsdl {
    tns: String,
    /// Schema element → direct child element names.
    elements: HashMap<String, Vec<String>>,
    /// Named complexType → direct child element names.
    types: HashMap<String, Vec<String>>,
    /// Top-level element → the named type it uses (`<element name="X" type="tns:T"/>`).
    element_types: HashMap<String, String>,
    /// Message → parts as (name, element-or-type local name, is element).
    messages: HashMap<String, Vec<(String, String, bool)>>,
    /// portType operations in order: (name, input message).
    operations: Vec<(String, String)>,
    /// Binding operation → (SOAPAction, style).
    actions: HashMap<String, (String, String)>,
    binding_style: String,
    soap12: bool,
    address: String,
}

fn parse(xml: &str, max_operations: usize) -> Wsdl {
    let mut w = Wsdl::default();
    // Namespace prefixes declared anywhere (WSDLs declare them on the root).
    let mut ns: HashMap<String, String> = HashMap::new();
    // Open elements: local name, and the name attribute of `element`s and `complexType`s.
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    let mut cur_message = String::new();
    let mut cur_op = String::new();
    // Inside the first wsdl:binding.
    let mut in_binding = false;
    let mut saw_binding = false;
    for t in tags(xml) {
        if !t.start {
            if let Some(pos) = stack.iter().rposition(|(l, _)| *l == t.local) {
                stack.truncate(pos);
            }
            if t.local == "binding" && stack.last().is_some_and(|(l, _)| l == "definitions") {
                in_binding = false;
            }
            continue;
        }
        for (k, v) in &t.attrs {
            if let Some(p) = k.strip_prefix("xmlns:") {
                ns.insert(p.to_owned(), v.clone());
            }
        }
        let name = t.attr("name").map(str::to_owned);
        let parent = stack.last().map(|(l, _)| l.as_str()).unwrap_or_default();
        match t.local.as_str() {
            "definitions" => w.tns = t.attr("targetNamespace").unwrap_or_default().to_owned(),
            "element" => {
                // A child of the nearest named schema element or complexType (inside its
                // sequence).
                if let Some((kind, owner)) = stack
                    .iter()
                    .rev()
                    .find(|(l, n)| (l == "element" || l == "complexType") && n.is_some())
                    .and_then(|(l, n)| Some((l.as_str(), n.clone()?)))
                {
                    if let Some(c) = name
                        .clone()
                        .or_else(|| t.attr("ref").map(|r| local(r).to_owned()))
                    {
                        let map = if kind == "element" {
                            &mut w.elements
                        } else {
                            &mut w.types
                        };
                        let kids = map.entry(owner).or_default();
                        if kids.len() < MAX_CHILDREN {
                            kids.push(c);
                        }
                    }
                } else if let Some(n) = &name {
                    w.elements.entry(n.clone()).or_default();
                    if let Some(ty) = t.attr("type") {
                        w.element_types.insert(n.clone(), local(ty).to_owned());
                    }
                }
            }
            "message" => cur_message = name.clone().unwrap_or_default(),
            "part" => {
                let (target, is_el) = match (t.attr("element"), t.attr("type")) {
                    (Some(e), _) => (local(e).to_owned(), true),
                    (None, Some(ty)) => (local(ty).to_owned(), false),
                    _ => (String::new(), false),
                };
                w.messages.entry(cur_message.clone()).or_default().push((
                    name.clone().unwrap_or_default(),
                    target,
                    is_el,
                ));
            }
            "binding" if parent == "definitions" => {
                in_binding = !saw_binding;
                saw_binding = true;
            }
            "binding" if in_binding && parent == "binding" => {
                w.binding_style = t.attr("style").unwrap_or("document").to_owned();
                let prefix = t.qname.split_once(':').map(|(p, _)| p).unwrap_or_default();
                w.soap12 = ns.get(prefix).is_some_and(|u| u.contains("/wsdl/soap12/"));
            }
            "operation" if parent == "portType" || (in_binding && parent == "binding") => {
                cur_op = name.clone().unwrap_or_default();
            }
            "operation" if in_binding && parent == "operation" => {
                let action = t.attr("soapAction").unwrap_or_default().to_owned();
                let style = t.attr("style").unwrap_or_default().to_owned();
                w.actions.insert(cur_op.clone(), (action, style));
            }
            "input" if parent == "operation" && stack.iter().any(|(l, _)| l == "portType") => {
                if let Some(m) = t.attr("message")
                    && w.operations.len() < max_operations
                {
                    w.operations.push((cur_op.clone(), local(m).to_owned()));
                }
            }
            "address" if w.address.is_empty() && stack.iter().any(|(l, _)| l == "port") => {
                w.address = t.attr("location").unwrap_or_default().to_owned();
            }
            _ => {}
        }
        if !t.end && stack.len() < MAX_NESTING {
            stack.push((
                t.local.clone(),
                if t.local == "element" || t.local == "complexType" {
                    name
                } else {
                    None
                },
            ));
        }
    }
    w
}

pub(super) fn looks_like_wsdl(text: &str) -> bool {
    let head: String = text.chars().take(4096).collect();
    head.trim_start().starts_with('<')
        && head.contains("definitions")
        && head.contains("schemas.xmlsoap.org/wsdl")
}

pub(super) fn operations(xml: &str, opts: &SpecImportOptions) -> Result<Vec<OpResult>, SpecError> {
    let w = parse(xml, op_budget(opts));
    let url = if opts.base_url.trim().is_empty() {
        w.address.clone()
    } else {
        opts.base_url.trim().to_owned()
    };
    if !is_absolute_http(&url) {
        return Err(SpecError::NoBaseUrl);
    }
    if w.operations.is_empty() {
        return Err(SpecError::Malformed(
            "WSDL without portType operations".to_owned(),
        ));
    }
    let env_ns = if w.soap12 {
        "http://www.w3.org/2003/05/soap-envelope"
    } else {
        "http://schemas.xmlsoap.org/soap/envelope/"
    };
    let mut out = Vec::new();
    for (op, message) in &w.operations {
        let label = format!("soap {op}");
        let Some(parts) = w.messages.get(message) else {
            out.push(Err(op_error(label, format!("message {message} not found"))));
            continue;
        };
        let (action, op_style) = w.actions.get(op).cloned().unwrap_or_default();
        let style = if op_style.is_empty() {
            w.binding_style.as_str()
        } else {
            op_style.as_str()
        };
        let child = |name: &str| format!("<tns:{name}>?</tns:{name}>");
        let content = if style == "rpc" {
            let inner: String = parts
                .iter()
                .map(|(n, _, _)| format!("<{n}>?</{n}>"))
                .collect();
            format!("<tns:{op}>{inner}</tns:{op}>")
        } else {
            parts
                .iter()
                .map(|(n, target, is_el)| {
                    let el = if *is_el { target.as_str() } else { n.as_str() };
                    // An element's own children, else those of the named type it uses; a
                    // `type=` part uses its type's.
                    let kids = if *is_el {
                        w.elements
                            .get(el)
                            .filter(|k| !k.is_empty())
                            .or_else(|| w.types.get(w.element_types.get(el)?))
                    } else {
                        w.types.get(target)
                    };
                    let kids: String = kids
                        .map(|k| k.iter().map(|c| child(c)).collect())
                        .unwrap_or_default();
                    format!("<tns:{el}>{kids}</tns:{el}>")
                })
                .collect()
        };
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<soap:Envelope xmlns:soap=\"{env_ns}\" xmlns:tns=\"{}\"><soap:Body>{content}</soap:Body></soap:Envelope>",
            w.tns
        );
        let headers = if w.soap12 {
            vec![(
                "Content-Type".to_owned(),
                format!("application/soap+xml; charset=utf-8; action=\"{action}\""),
            )]
        } else {
            vec![
                (
                    "Content-Type".to_owned(),
                    "text/xml; charset=utf-8".to_owned(),
                ),
                ("SOAPAction".to_owned(), format!("\"{action}\"")),
            ]
        };
        out.push(Ok(Op {
            label,
            method: "POST".to_owned(),
            url: url.clone(),
            headers,
            body: body.into_bytes(),
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WSDL: &str = r#"<?xml version="1.0"?>
<!-- a comment with <tags> -->
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:tns="urn:users" xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:users">
  <wsdl:types><xs:schema targetNamespace="urn:users">
    <xs:element name="GetUser"><xs:complexType><xs:sequence>
      <xs:element name="id" type="xs:int"/><xs:element name="fields" type="xs:string" minOccurs="0"/>
    </xs:sequence></xs:complexType></xs:element>
    <xs:element name="GetUserResponse"><xs:complexType><xs:sequence><xs:element name="name" type="xs:string"/></xs:sequence></xs:complexType></xs:element>
    <xs:element name="Ping"><xs:complexType/></xs:element>
  </xs:schema></wsdl:types>
  <wsdl:message name="GetUserIn"><wsdl:part name="parameters" element="tns:GetUser"/></wsdl:message>
  <wsdl:message name="GetUserOut"><wsdl:part name="parameters" element="tns:GetUserResponse"/></wsdl:message>
  <wsdl:message name="PingIn"><wsdl:part name="parameters" element="tns:Ping"/></wsdl:message>
  <wsdl:portType name="Users">
    <wsdl:operation name="GetUser"><wsdl:input message="tns:GetUserIn"/><wsdl:output message="tns:GetUserOut"/></wsdl:operation>
    <wsdl:operation name="Ping"><wsdl:input message="tns:PingIn"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="UsersSoap" type="tns:Users">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetUser"><soap:operation soapAction="urn:users/GetUser"/><wsdl:input><soap:body use="literal"/></wsdl:input></wsdl:operation>
    <wsdl:operation name="Ping"><soap:operation soapAction="urn:users/Ping"/></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="UsersService"><wsdl:port name="p" binding="tns:UsersSoap"><soap:address location="http://soap.test/users.asmx"/></wsdl:port></wsdl:service>
</wsdl:definitions>"#;

    #[test]
    fn document_literal_operations() {
        assert!(looks_like_wsdl(WSDL));
        let ops: Vec<Op> = operations(WSDL, &SpecImportOptions::default())
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].url, "http://soap.test/users.asmx");
        assert_eq!(
            ops[0].headers[1],
            ("SOAPAction".to_owned(), "\"urn:users/GetUser\"".to_owned())
        );
        let body = String::from_utf8(ops[0].body.clone()).unwrap();
        assert!(body.contains("xmlns:tns=\"urn:users\""), "{body}");
        assert!(body.contains("<soap:Body><tns:GetUser><tns:id>?</tns:id><tns:fields>?</tns:fields></tns:GetUser></soap:Body>"), "{body}");
        let ping = String::from_utf8(ops[1].body.clone()).unwrap();
        assert!(ping.contains("<tns:Ping></tns:Ping>"), "{ping}");
        let other = SpecImportOptions {
            base_url: "https://other.test/svc".to_owned(),
            ..SpecImportOptions::default()
        };
        assert_eq!(
            operations(WSDL, &other).unwrap()[0].as_ref().unwrap().url,
            "https://other.test/svc"
        );
    }

    #[test]
    fn named_complex_types_give_their_children() {
        let named = WSDL.replace(
            r#"<xs:element name="GetUser"><xs:complexType><xs:sequence>
      <xs:element name="id" type="xs:int"/><xs:element name="fields" type="xs:string" minOccurs="0"/>
    </xs:sequence></xs:complexType></xs:element>"#,
            r#"<xs:complexType name="GetUserT"><xs:sequence><xs:element name="id" type="xs:int"/></xs:sequence></xs:complexType>
    <xs:element name="GetUser" type="tns:GetUserT"/>"#,
        );
        assert_ne!(named, WSDL, "the fixture changed");
        let ops = operations(&named, &SpecImportOptions::default()).unwrap();
        let body = String::from_utf8(ops[0].as_ref().unwrap().body.clone()).unwrap();
        assert!(
            body.contains("<tns:GetUser><tns:id>?</tns:id></tns:GetUser>"),
            "{body}"
        );
    }

    #[test]
    fn rpc_style_and_soap12() {
        let rpc = WSDL.replace("style=\"document\"", "style=\"rpc\"").replace(
            "http://schemas.xmlsoap.org/wsdl/soap/\"",
            "http://schemas.xmlsoap.org/wsdl/soap12/\"",
        );
        let ops: Vec<Op> = operations(&rpc, &SpecImportOptions::default())
            .unwrap()
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let body = String::from_utf8(ops[0].body.clone()).unwrap();
        assert!(
            body.contains("<tns:GetUser><parameters>?</parameters></tns:GetUser>"),
            "{body}"
        );
        assert!(
            body.contains("http://www.w3.org/2003/05/soap-envelope"),
            "{body}"
        );
        assert!(ops[0].headers[0].1.contains("action=\"urn:users/GetUser\""));
    }
}
