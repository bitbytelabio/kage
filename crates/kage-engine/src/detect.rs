//! Protocol detection, canonical addresses, content sniffing and error-kind mapping.

use std::error::Error as StdError;

use http::Uri;

use crate::error::ProxyError;

/// Default `StreamLargeBodies` threshold (`5 << 20` = 5 MiB).
pub const DEFAULT_STREAM_LARGE_BODIES: usize = 5 << 20;

/// Exact body returned on direct non-proxy HTTP requests (48 UTF-8 bytes).
pub const DIRECT_REQUEST_BODY: &str = "This is a proxy server; you cannot send requests directly.";

/// Detects TLS record magic (`0x16 0x03 <=0x03`).
pub fn is_tls(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x03
}

/// Detects a plain WebSocket upgrade request on peeked bytes (`Upgrade: websocket` and
/// `Connection` *contains* `upgrade`, case-insensitive).
pub fn is_websocket_plain(buf: &[u8]) -> bool {
    let Some(parsed) = parse_http1_request_head(buf) else {
        return false;
    };
    let mut upgrade_ok = false;
    let mut conn_ok = false;
    for (k, v) in parsed.headers {
        if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
            upgrade_ok = true;
        } else if k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade")
        {
            conn_ok = true;
        }
    }
    upgrade_ok && conn_ok
}

/// Parsed HTTP/1 request head used for plain WebSocket upgrades inside CONNECT.
#[derive(Debug, Clone)]
pub(crate) struct ParsedHttp1Head {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub head_len: usize,
}

/// Parses an HTTP/1.x request head if `\r\n\r\n` (or `\n\n`) is present.
pub(crate) fn parse_http1_request_head(buf: &[u8]) -> Option<ParsedHttp1Head> {
    let (head_end, sep_len) = find_header_end(buf)?;
    let head = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head.split('\n');
    let req_line = lines.next()?.trim_end_matches('\r');
    let mut parts = req_line.splitn(3, ' ');
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let version = parts.next()?.to_owned();
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        return None;
    }
    let mut headers = Vec::new();
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let colon = line.find(':')?;
        let name = line[..colon].trim();
        let val = line[colon + 1..].trim();
        headers.push((name.to_owned(), val.to_owned()));
    }
    Some(ParsedHttp1Head {
        method,
        target,
        version,
        headers,
        head_len: head_end + sep_len,
    })
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
    }
    None
}

/// Returns `host:port`, filling default ports for `http`, `https`, `ws`, `wss` and the SOCKS
/// schemes
/// (`host:` for another scheme without port).
pub fn canonical_addr(scheme: &str, host: &str, port: Option<u16>) -> String {
    const DEFAULT_PORTS: [(&str, u16); 8] = [
        ("http", 80),
        ("ws", 80),
        ("https", 443),
        ("wss", 443),
        ("socks5", 1080),
        ("socks5h", 1080),
        ("socks4", 1080),
        ("socks4a", 1080),
    ];
    let port = port.or_else(|| {
        DEFAULT_PORTS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
            .map(|&(_, p)| p)
    });
    kage_scope::join_host_port(host, &port.map(|p| p.to_string()).unwrap_or_default())
}

/// [`canonical_addr`] of a request target.
pub fn uri_addr(u: &Uri) -> String {
    canonical_addr(u.scheme_str().unwrap_or(""), uri_hostname(u), u.port_u16())
}

/// [`canonical_addr`] of an upstream proxy URL.
pub fn url_addr(u: &url::Url) -> String {
    canonical_addr(u.scheme(), url_hostname(u), u.port())
}

/// The host of a request target without the brackets of an IPv6 literal; empty without an
/// authority.
pub fn uri_hostname(u: &Uri) -> &str {
    u.host().map_or("", strip_brackets)
}

/// The `host[:port]` of a request target (its authority without userinfo); empty without an
/// authority.
pub fn uri_host_port(u: &Uri) -> &str {
    u.authority()
        .and_then(|a| a.as_str().rsplit('@').next())
        .unwrap_or("")
}

/// The host of a URL without the brackets of an IPv6 literal; empty without a host.
pub fn url_hostname(u: &url::Url) -> &str {
    u.host_str().map_or("", strip_brackets)
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Formats `host:port`, bracketing IPv6 addresses.
/// Splits `host:port` (supporting `[ipv6]:port`). Returns `(host, Some(port))` or `(raw, None)`.
pub(crate) fn split_host_port(addr: &str) -> (&str, Option<&str>) {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return (host, None);
        }
        if let Some(port) = after.strip_prefix(':')
            && !port.is_empty()
        {
            return (host, Some(port));
        }
        return (addr, None);
    }
    if let Some(idx) = addr.rfind(':')
        && !addr[..idx].contains(':')
    {
        let port = &addr[idx + 1..];
        if !port.is_empty() {
            return (&addr[..idx], Some(port));
        }
    }
    (addr, None)
}

/// Maps `http::Version` to its protocol string (`HTTP/1.1`, `HTTP/2.0`, …).
pub fn proto_string(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

/// Maps a hyper client error by error kind into a [`ProxyError`] carrying passthrough keywords.
pub(crate) fn map_hyper_error(err: &hyper::Error, is_head_request: bool) -> ProxyError {
    let text = err.to_string();
    let low = text.to_ascii_lowercase();

    if is_head_request
        && (low.contains("unexpected") || low.contains("body") || low.contains("head"))
    {
        return ProxyError::HeadWithBody(text);
    }

    if err.is_parse() || err.is_parse_status() || err.is_parse_too_large() {
        return ProxyError::Malformed(text);
    }

    // Walk source chain for HTTP/2 protocol / GOAWAY / RST errors.
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let s = e.to_string().to_ascii_lowercase();
        if s.contains("http2")
            || s.contains("http/2")
            || s.contains("goaway")
            || s.contains("protocol_error")
            || s.contains("protocol error")
            || s.contains("stream error")
            || s.contains("frame")
            || s.contains("h2")
        {
            return ProxyError::Http2(text);
        }
        cur = e.source();
    }

    if low.contains("malformed") || low.contains("invalid http") {
        return ProxyError::Malformed(text);
    }

    ProxyError::Other(text)
}

/// Maps an `http2` (fingerprint-mirroring client) error like [`map_hyper_error`] maps hyper's.
#[cfg(feature = "browser-fingerprint")]
pub(crate) fn map_h2_error(err: &http2::Error) -> ProxyError {
    if err.is_io() {
        return ProxyError::Other(err.to_string());
    }
    ProxyError::Http2(err.to_string())
}

/// Whether an `http2` error on an opened stream proves the server never processed the request
/// (RFC 9113 §8.7): a GOAWAY that excluded the stream, or `REFUSED_STREAM`.
#[cfg(feature = "browser-fingerprint")]
pub(crate) fn h2_unprocessed(err: &http2::Error) -> bool {
    err.is_remote() && (err.is_go_away() || err.reason() == Some(http2::Reason::REFUSED_STREAM))
}

/// [`h2_unprocessed`] for hyper's HTTP/2 client: the `h2` error in the source chain.
// Not `is_canceled()`: hyper also cancels a request whose stream may already be on the wire
// when a graceful GOAWAY arrives; requests it never sent come back via `TrySendError`.
pub(crate) fn hyper_h2_unprocessed(err: &hyper::Error) -> bool {
    let mut cur = err.source();
    while let Some(e) = cur {
        if let Some(h2) = e.downcast_ref::<h2::Error>() {
            return h2.is_remote()
                && (h2.is_go_away() || h2.reason() == Some(h2::Reason::REFUSED_STREAM));
        }
        cur = e.source();
    }
    false
}

/// Sniffs a `Content-Type` for a body that arrived without one: file signatures and HTML/XML
/// markup via `infer`, then `text/plain` for UTF-8 text, else `application/octet-stream`.
pub fn detect_content_type(data: &[u8]) -> &'static str {
    match infer::get(data).map(|t| t.mime_type()) {
        Some("text/html") => "text/html; charset=utf-8",
        Some("text/xml") => "text/xml; charset=utf-8",
        Some(mime) => mime,
        None if is_utf8_prefix(data) => "text/plain; charset=utf-8",
        None => "application/octet-stream",
    }
}

/// Whether `data` is UTF-8, allowing a multi-byte character cut off by the sniff window.
fn is_utf8_prefix(data: &[u8]) -> bool {
    match std::str::from_utf8(data) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

/// Returns whether an HTTP status code permits a response body (RFC 9110).
pub(crate) fn body_allowed_for_status(status: u16) -> bool {
    !((100..=199).contains(&status) || status == 204 || status == 304)
}

/// Most TLS record bytes read for one ClientHello (post-quantum key shares span records).
pub(crate) const MAX_HELLO_RECORDS: usize = 64 * 1024;

/// What the start of a client stream holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HelloScan {
    /// TLS handshake records so far, the handshake message not complete yet.
    Incomplete,
    /// Not a TLS handshake.
    NotTls,
    /// The whole handshake message (type byte and 3-byte length first).
    Hello(Vec<u8>),
}

/// Reassembles the first handshake message from the TLS records at the start of `records`,
/// across as many records as it spans.
pub(crate) fn scan_client_hello(records: &[u8]) -> HelloScan {
    let mut msg = Vec::new();
    let mut off = 0;
    loop {
        if msg.len() >= 4 {
            let total = 4
                + ((usize::from(msg[1]) << 16) | (usize::from(msg[2]) << 8) | usize::from(msg[3]));
            if msg.len() >= total {
                msg.truncate(total);
                return HelloScan::Hello(msg);
            }
        }
        let Some(&kind) = records.get(off) else {
            return HelloScan::Incomplete;
        };
        if kind != 0x16 {
            return HelloScan::NotTls;
        }
        let Some(head) = records.get(off..off + 5) else {
            return HelloScan::Incomplete;
        };
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        let Some(payload) = records.get(off + 5..off + 5 + len) else {
            return HelloScan::Incomplete;
        };
        msg.extend_from_slice(payload);
        off += 5 + len;
    }
}

/// SNI and ALPN of a TLS ClientHello handshake message (type byte and 3-byte length first);
/// `(None, [])` when it does not parse.
pub(crate) fn sni_alpn(msg: &[u8]) -> (Option<String>, Vec<Vec<u8>>) {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = (b.get(..n)?, b.get(n..)?);
        *b = rest;
        Some(head)
    }
    fn u8_len<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = usize::from(*take(b, 1)?.first()?);
        take(b, n)
    }
    fn u16_len<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
        let l = take(b, 2)?;
        take(b, usize::from(u16::from_be_bytes([l[0], l[1]])))
    }
    let parsed = (|| {
        let mut b = msg;
        if *take(&mut b, 1)?.first()? != 0x01 {
            return None;
        }
        take(&mut b, 3 + 2 + 32)?;
        u8_len(&mut b)?;
        u16_len(&mut b)?;
        u8_len(&mut b)?;
        let mut exts = u16_len(&mut b)?;
        let mut sni = None;
        let mut alpn = Vec::new();
        while !exts.is_empty() {
            let ty = take(&mut exts, 2)?;
            let mut data = u16_len(&mut exts)?;
            match u16::from_be_bytes([ty[0], ty[1]]) {
                0x0000 => {
                    let mut list = u16_len(&mut data)?;
                    while !list.is_empty() {
                        let kind = *take(&mut list, 1)?.first()?;
                        let name = u16_len(&mut list)?;
                        if kind == 0 {
                            sni = Some(String::from_utf8_lossy(name).into_owned());
                        }
                    }
                }
                0x0010 => {
                    let mut list = u16_len(&mut data)?;
                    while !list.is_empty() {
                        alpn.push(u8_len(&mut list)?.to_vec());
                    }
                }
                _ => {}
            }
        }
        Some((sni, alpn))
    })();
    parsed.unwrap_or((None, Vec::new()))
}

/// TLS hello bytes for tests.
#[cfg(test)]
pub(crate) mod hello_fixtures {
    /// A minimal ClientHello handshake message with SNI `host`.
    pub(crate) fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = vec![0u8]; // host_name
        sni.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        sni.extend_from_slice(name);
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&u16::try_from(sni.len() + 2).unwrap().to_be_bytes());
        ext.extend_from_slice(&u16::try_from(sni.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7u8; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut msg = vec![1, 0];
        msg.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        msg.extend_from_slice(&body);
        msg
    }

    pub(crate) fn record(payload: &[u8]) -> Vec<u8> {
        let mut r = vec![0x16, 3, 1];
        r.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        r.extend_from_slice(payload);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::hello_fixtures::{client_hello, record};
    use super::{
        HelloScan, detect_content_type, parse_http1_request_head, scan_client_hello, sni_alpn,
    };

    #[test]
    fn hellos_reassemble_across_records() {
        let msg = client_hello("a.example");
        let (first, second) = msg.split_at(20);
        let one = record(first);
        let mut both = one.clone();
        both.extend_from_slice(&record(second));
        match scan_client_hello(&both) {
            HelloScan::Hello(m) => {
                assert_eq!(m, msg);
                assert_eq!(sni_alpn(&m).0.as_deref(), Some("a.example"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(scan_client_hello(&one), HelloScan::Incomplete);
        assert_eq!(
            scan_client_hello(&both[..one.len() + 3]),
            HelloScan::Incomplete
        );
        assert_eq!(scan_client_hello(&[0x17, 3, 3, 0, 1, 0]), HelloScan::NotTls);
    }

    #[test]
    fn sniffs_markup_text_and_binary() {
        assert_eq!(
            detect_content_type(b"  <!DOCTYPE html><html></html>"),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            detect_content_type(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            "image/png"
        );
        // A window ending inside a multi-byte character is still text.
        assert_eq!(
            detect_content_type(&"plain é".as_bytes()[..7]),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            detect_content_type(&[0x80, 0x81, 0x00, 0x00]),
            "application/octet-stream"
        );
    }

    #[test]
    fn parses_http1_head_with_method_and_version() {
        let raw = b"GET /chat?room=1 HTTP/1.1\r\nHost: ws.example\r\nCookie: sid=1\r\n\r\nextra";
        let head = parse_http1_request_head(raw).expect("parsed head");
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/chat?room=1");
        assert_eq!(head.version, "HTTP/1.1");
        assert_eq!(
            head.headers,
            vec![
                ("Host".to_owned(), "ws.example".to_owned()),
                ("Cookie".to_owned(), "sid=1".to_owned()),
            ]
        );
        assert_eq!(&raw[head.head_len..], b"extra");
    }
}
