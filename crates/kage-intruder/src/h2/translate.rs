//! Translating an HTTP/1 request into HTTP/2 fields and an HTTP/2 response back into text.

use crate::bytes::find;
use crate::endpoint::Endpoint;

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

pub(crate) fn to_h2(request: &[u8], ep: &Endpoint) -> Result<H2Request, String> {
    let (head, body) = match find(request, b"\r\n\r\n") {
        Some(i) => (&request[..i], request[i + 4..].to_vec()),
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
    let fields: Vec<(Vec<u8>, &[u8])> = lines
        .filter_map(|line| {
            let colon = line.iter().position(|&b| b == b':')?;
            Some((
                line[..colon].trim_ascii().to_ascii_lowercase(),
                line[colon + 1..].trim_ascii(),
            ))
        })
        .filter(|(n, _)| !n.is_empty())
        .collect();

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

    let mut headers = vec![
        (b":method".to_vec(), method.to_vec()),
        (b":authority".to_vec(), authority),
        (b":scheme".to_vec(), ep.scheme.as_str().as_bytes().to_vec()),
        (b":path".to_vec(), path),
    ];
    for (name, value) in fields {
        if DROPPED.contains(&name.as_slice()) || (name == b"te" && value != b"trailers") {
            continue;
        }
        headers.push((name, value.to_vec()));
    }
    Ok(H2Request { headers, body })
}

/// `HTTP/2 <status>` plus the regular fields in arrival order and a blank line.
pub(crate) fn render_head(status: &[u8], headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"HTTP/2 ".to_vec();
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
        let h2 = to_h2(req, &ep()).unwrap();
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
        let h2 = to_h2(b"GET http://o.test:81 HTTP/1.1\r\n\r\n", &ep()).unwrap();
        assert_eq!(h2.headers[1].1, b"o.test:81");
        assert_eq!(h2.headers[3].1, b"/");
        let h2 = to_h2(b"GET / HTTP/1.1\r\n\r\n", &ep()).unwrap();
        assert_eq!(h2.headers[1].1, b"fallback.test");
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
