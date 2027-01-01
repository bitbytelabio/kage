//! Translating an HTTP/1 request into HTTP/2 fields and an HTTP/2 response back into text.

use std::borrow::Cow;

use kage_wire::bytes::{find, latin1_decode};
use kage_wire::endpoint::Endpoint;

pub(crate) struct H2Request {
    pub(crate) headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) body: Vec<u8>,
}

const DROPPED: &[&[u8]] = &[
    b"host",
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// `kettled` (Turbo Intruder's `kettled=True`) keeps every field, lets `:name` lines replace the
/// implied pseudo-headers and decodes the `^` escapes of [`kettle_decode`] in names and values.
pub(crate) fn to_h2(request: &[u8], ep: &Endpoint, kettled: bool) -> Result<H2Request, String> {
    // The first empty line ends the head, whatever ends the lines around it.
    let empty = [&b"\n\n"[..], b"\n\r\n"]
        .iter()
        .filter_map(|eols| Some((find(request, eols)?, eols.len())))
        .min();
    let (head, body) = match empty {
        Some((at, len)) => (&request[..at], request[at + len..].to_vec()),
        None => (request, Vec::new()),
    };
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start = lines.next().unwrap_or_default();
    let mut parts = start.splitn(3, |&b| b == b' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err("malformed request line".to_owned());
    };
    if method.is_empty() || target.is_empty() {
        return Err("malformed request line".to_owned());
    }
    let mut fields: Vec<(Vec<u8>, Cow<'_, [u8]>)> = Vec::new();
    for line in lines {
        // Kettled `:path: /x` names the field `:path`.
        let from = usize::from(kettled && line.starts_with(b":"));
        let Some(colon) = line[from..].iter().position(|&b| b == b':') else {
            continue;
        };
        let colon = colon + from;
        let name = line[..colon].trim_ascii().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        if !kettled {
            fields.push((name, Cow::Borrowed(value)));
            continue;
        }
        let name = match kettle_decode(&name)? {
            Cow::Borrowed(_) => name,
            Cow::Owned(n) => n,
        };
        fields.push((name, kettle_decode(value)?));
    }

    let absolute = [&b"http://"[..], b"https://"].iter().find_map(|p| {
        (target.len() >= p.len() && target[..p.len()].eq_ignore_ascii_case(p))
            .then(|| &target[p.len()..])
    });
    let (authority, path) = match absolute {
        Some(rest) => {
            let slash = rest
                .iter()
                .position(|&b| b == b'/' || b == b'?')
                .unwrap_or(rest.len());
            let path = match &rest[slash..] {
                [] => b"/".to_vec(),
                [b'?', ..] => [b"/", &rest[slash..]].concat(),
                p => p.to_vec(),
            };
            (rest[..slash].to_vec(), path)
        }
        None => {
            let host = fields
                .iter()
                .find(|(n, _)| n == b"host")
                .map(|(_, v)| v.to_vec());
            (
                host.unwrap_or_else(|| ep.authority().into_bytes()),
                target.to_vec(),
            )
        }
    };
    let implied = [
        (&b":method"[..], method.to_vec()),
        (b":authority", authority),
        (b":scheme", ep.scheme.as_str().as_bytes().to_vec()),
        (b":path", path),
    ];

    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(fields.len() + implied.len());
    if !kettled {
        headers.extend(implied.map(|(n, v)| (n.to_vec(), v)));
        for (name, value) in fields {
            if DROPPED.contains(&name.as_slice())
                || (name == b"te" && value.as_ref() != b"trailers")
            {
                continue;
            }
            headers.push((name, value.into_owned()));
        }
        return Ok(H2Request { headers, body });
    }
    let (supplied, regular): (Vec<_>, Vec<_>) =
        fields.into_iter().partition(|(n, _)| n.starts_with(b":"));
    headers.extend(supplied.into_iter().map(|(n, v)| (n, v.into_owned())));
    let mut drop_host = !headers.iter().any(|(n, _)| n == b":authority");
    for (name, value) in implied {
        if !headers.iter().any(|(n, _)| n == name) {
            headers.push((name.to_vec(), value));
        }
    }
    for (name, value) in regular {
        if drop_host && name == b"host" {
            drop_host = false;
            continue;
        }
        headers.push((name, value.into_owned()));
    }
    Ok(H2Request { headers, body })
}

/// Turbo Intruder's kettle escapes: `^~` CR LF, `^r` CR, `^n` LF, `^0` NUL, `^s` space,
/// `^xNN` the byte `0xNN`, `^^` a caret.
fn kettle_decode(text: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    if !text.contains(&b'^') {
        return Ok(Cow::Borrowed(text));
    }
    let hex = |b: Option<&u8>| b.and_then(|&b| char::from(b).to_digit(16));
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        if b != b'^' {
            out.push(b);
            i += 1;
            continue;
        }
        let at = i;
        let Some(&c) = text.get(i + 1) else {
            return Err(format!(
                "kettle escape ^ at offset {at}: nothing follows it"
            ));
        };
        i += 2;
        match c {
            b'~' => out.extend_from_slice(b"\r\n"),
            b'r' => out.push(b'\r'),
            b'n' => out.push(b'\n'),
            b'0' => out.push(0),
            b's' => out.push(b' '),
            b'^' => out.push(b'^'),
            b'x' => {
                let (Some(high), Some(low)) = (hex(text.get(i)), hex(text.get(i + 1))) else {
                    let seq = latin1_decode(&text[at..text.len().min(at + 4)]);
                    return Err(format!(
                        "kettle escape {seq} at offset {at}: ^xNN needs two hex digits"
                    ));
                };
                // Two hex digits fit a byte.
                out.push((high * 16 + low) as u8);
                i += 2;
            }
            other => {
                return Err(format!(
                    "kettle escape ^{} at offset {at}: not a recognised escape",
                    char::from(other)
                ));
            }
        }
    }
    Ok(Cow::Owned(out))
}

/// `HTTP/2 <status>` plus the regular fields in arrival order and a blank line.
pub(crate) fn render_head(status: &[u8], headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    render_head_as(b"HTTP/2", status, headers)
}

/// [`render_head`] with another protocol token (`HTTP/3`).
pub(crate) fn render_head_as(
    proto: &[u8],
    status: &[u8],
    headers: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut out = proto.to_vec();
    out.push(b' ');
    out.extend_from_slice(status);
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers.iter().filter(|(n, _)| !n.starts_with(b":")) {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep() -> Endpoint {
        Endpoint::parse("https://fallback.test").unwrap()
    }

    #[test]
    fn drops_connection_headers() {
        let req = b"POST /p?q HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nX-Y: z\r\nTE: gzip\r\n\r\nbody";
        let h2 = to_h2(req, &ep(), false).unwrap();
        let names: Vec<(&[u8], &[u8])> = h2
            .headers
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        assert_eq!(
            names,
            [
                (&b":method"[..], &b"POST"[..]),
                (b":authority", b"a.test"),
                (b":scheme", b"https"),
                (b":path", b"/p?q"),
                (b"x-y", b"z"),
            ]
        );
        assert_eq!(h2.body, b"body");
    }

    #[test]
    fn absolute_form_and_fallback_authority() {
        let h2 = to_h2(b"GET http://o.test:81 HTTP/1.1\r\n\r\n", &ep(), false).unwrap();
        assert_eq!(h2.headers[1].1, b"o.test:81");
        assert_eq!(h2.headers[3].1, b"/");
        let h2 = to_h2(b"GET / HTTP/1.1\r\n\r\n", &ep(), false).unwrap();
        assert_eq!(h2.headers[1].1, b"fallback.test");
    }

    /// Regression: a head that ends in `\n\r\n` went on into the body, whose lines became fields.
    #[test]
    fn the_first_empty_line_ends_the_head() {
        for eol in ["\n\n", "\n\r\n", "\r\n\n", "\r\n\r\n"] {
            let req = format!("POST / HTTP/1.1\nX: 1{eol}Host: body.test\r\n");
            let h2 = to_h2(req.as_bytes(), &ep(), false).unwrap();
            assert_eq!(h2.headers[1].1, b"fallback.test", "{eol:?}");
            assert_eq!(h2.body, b"Host: body.test\r\n", "{eol:?}");
        }
    }

    fn fields(req: &[u8], kettled: bool) -> Vec<(String, String)> {
        to_h2(req, &ep(), kettled)
            .unwrap()
            .headers
            .into_iter()
            .map(|(n, v)| (latin1_decode(&n), latin1_decode(&v)))
            .collect()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|&(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    }

    #[test]
    fn kettled_keeps_fields_and_decodes_escapes() {
        let req = b"POST /p HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nFoo: b^~x: y\r\nX^x41: ^s1\r\n\r\n";
        assert_eq!(
            fields(req, true),
            pairs(&[
                (":method", "POST"),
                (":authority", "a.test"),
                (":scheme", "https"),
                (":path", "/p"),
                ("transfer-encoding", "chunked"),
                ("foo", "b\r\nx: y"),
                ("xA", " 1"),
            ])
        );
        assert_eq!(
            fields(req, false),
            pairs(&[
                (":method", "POST"),
                (":authority", "a.test"),
                (":scheme", "https"),
                (":path", "/p"),
                ("foo", "b^~x: y"),
                ("x^x41", "^s1"),
            ])
        );
    }

    #[test]
    fn kettled_pseudo_headers_replace_implied() {
        let req = b"GET /ignored HTTP/1.1\r\nHost: a.test\r\n:path: /actual HTTP/1.1^~x: y\r\n:path: /second\r\n:authority: b.test\r\n\r\n";
        assert_eq!(
            fields(req, true),
            pairs(&[
                (":path", "/actual HTTP/1.1\r\nx: y"),
                (":path", "/second"),
                (":authority", "b.test"),
                (":method", "GET"),
                (":scheme", "https"),
                ("host", "a.test"),
            ])
        );
    }

    #[test]
    fn kettled_rejects_bad_escapes() {
        let err = |value: &str| {
            let req = format!("GET / HTTP/1.1\r\nFoo: {value}\r\n\r\n");
            to_h2(req.as_bytes(), &ep(), true).err().unwrap()
        };
        assert_eq!(
            err("a^q"),
            "kettle escape ^q at offset 1: not a recognised escape"
        );
        assert_eq!(err("a^"), "kettle escape ^ at offset 1: nothing follows it");
        assert_eq!(
            err("^x4"),
            "kettle escape ^x4 at offset 0: ^xNN needs two hex digits"
        );
    }

    #[test]
    fn renders_response_head() {
        let head = render_head(
            b"200",
            &[
                (b":status".to_vec(), b"200".to_vec()),
                (b"x".to_vec(), b"1".to_vec()),
            ],
        );
        assert_eq!(head, b"HTTP/2 200\r\nx: 1\r\n\r\n");
    }
}
