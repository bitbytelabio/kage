//! Proxy URL parsing and the engine's `--proxy-server` argument.
//!
//! [kage-shardx] The upstream UDP/TLS pre-launch probes (SOCKS5 UDP_ASSOCIATE, HTTP bound
//! UDP, TLS to ShardX proxies: `proxy_tls.rs`, `connect_udp.rs`) are stripped: Kage's
//! capture proxy is loopback and known to work, and probe traffic must not land in captures.

use anyhow::{Context, Result, anyhow};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyScheme {
    Socks5,
    Http,
    Https,
}

impl ProxyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyScheme::Socks5 => "socks5",
            ProxyScheme::Http => "http",
            ProxyScheme::Https => "https",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedProxy {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl ParsedProxy {
    /// Host without IPv6 square brackets, for socket / DNS lookups (`lookup_host`,
    /// `TcpStream::connect`). Keep [`Self::host`] when formatting URL strings.
    pub fn connect_host(&self) -> &str {
        self.host.trim_matches(['[', ']'])
    }

    /// For reqwest through this proxy (direct TLS to an `https://` proxy uses the public roots).
    pub(crate) fn tls_for_reqwest(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder> {
        Ok(builder)
    }
}

/// Whether `raw` explicitly writes `:digits` in its authority (after any `userinfo@`, and
/// after `]` for IPv6 literals). `url::Url::port()` omits default ports (`:80` for `http`,
/// `:443` for `https`), so checking the raw authority distinguishes `http://h:80` from
/// portless `http://h`.
fn has_explicit_port(raw: &str) -> bool {
    let Some((_, after_scheme)) = raw.trim().split_once("://") else {
        return false;
    };
    let authority = after_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let port = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split_once(']')
            .and_then(|(_, after)| after.strip_prefix(':'))
    } else {
        hostport.rsplit_once(':').map(|(_, p)| p)
    };
    port.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse_proxy(url: &str) -> Result<ParsedProxy> {
    let u = Url::parse(url).with_context(|| format!("bad proxy URL: {url}"))?;
    let scheme = match u.scheme() {
        "socks5" | "socks5h" => ProxyScheme::Socks5,
        "http" => ProxyScheme::Http,
        "https" => ProxyScheme::Https,
        other => return Err(anyhow!("Unsupported proxy scheme: {other}")),
    };
    let host = u
        .host_str()
        .ok_or_else(|| anyhow!("proxy URL missing host"))?;
    let port = u
        .port()
        .or_else(|| {
            has_explicit_port(url)
                .then(|| u.port_or_known_default())
                .flatten()
        })
        .ok_or_else(|| anyhow!("proxy URL missing port"))?;
    let decode = |s: &str| percent_decode(s);
    Ok(ParsedProxy {
        scheme,
        host: host.to_string(),
        port,
        username: decode(u.username()),
        password: decode(u.password().unwrap_or("")),
    })
}

/// "%2C" back to ",". Anything that is not a well-formed escape stands as it
/// is, so a password with a per-cent sign in it survives.
///
/// Form decoding was used here, and it reads "&" as the end of a field and
/// "+" as a space — so a password containing either came back cut short or
/// altered. Userinfo is percent-encoded, not form-encoded.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                let byte = (hi * 16 + lo) as u8;
                if byte >= 0x20 {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Everything outside the unreserved set, percent-encoded.
///
/// Form encoding writes a space as "+", which is a plus sign to whoever
/// reads the string back, so a password with a space arrived at the proxy
/// wrong. The engine's `--proxy-server` is also a list of rules where ",",
/// ";" and "=" are punctuation, and providers put all three in usernames.
pub(crate) fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Format as the ShardX engine's `--proxy-server` argument (URL-encoded
/// `user:pass@` when present). Mirrors the launcher's
/// `ProxyEntry::to_proxy_server_arg`.
pub fn proxy_to_arg(p: &ParsedProxy) -> String {
    proxy_to_arg_tls(p, false)
}

/// [`proxy_to_arg`], with `tls`: an HTTP proxy goes as `https://` — TLS to the
/// proxy on the same port, TCP and UDP alike. `https://` is TLS whatever it says.
pub fn proxy_to_arg_tls(p: &ParsedProxy, tls: bool) -> String {
    let scheme = if tls && p.scheme == ProxyScheme::Http {
        "https"
    } else {
        p.scheme.as_str()
    };
    let host_port = format!("{}:{}", p.host, p.port);
    if p.username.is_empty() && p.password.is_empty() {
        format!("{scheme}://{host_port}")
    } else {
        format!(
            "{scheme}://{}:{}@{host_port}",
            encode(&p.username),
            encode(&p.password)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_round_trips_through_the_engine_argument() {
        let p = parse_proxy("http://k:agent%2Dab%26c@127.0.0.1:8080").unwrap();
        assert_eq!(
            (p.scheme, p.port, p.username.as_str(), p.password.as_str()),
            (ProxyScheme::Http, 8080, "k", "agent-ab&c")
        );
        assert_eq!(proxy_to_arg(&p), "http://k:agent-ab%26c@127.0.0.1:8080");
        assert_eq!(
            proxy_to_arg_tls(&p, true),
            "https://k:agent-ab%26c@127.0.0.1:8080"
        );
        assert!(parse_proxy("ftp://h:1").is_err());
        assert!(parse_proxy("http://h").is_err());
    }

    #[test]
    fn explicit_default_ports_are_accepted_and_portless_urls_stay_rejected() {
        let http80 = parse_proxy("http://127.0.0.1:80").unwrap();
        assert_eq!(
            (http80.scheme, http80.host.as_str(), http80.port),
            (ProxyScheme::Http, "127.0.0.1", 80)
        );
        let https443 = parse_proxy("https://u:p@proxy.example.com:443").unwrap();
        assert_eq!(
            (
                https443.scheme,
                https443.host.as_str(),
                https443.port,
                https443.username.as_str(),
                https443.password.as_str(),
            ),
            (ProxyScheme::Https, "proxy.example.com", 443, "u", "p")
        );
        let v6_80 = parse_proxy("http://[::1]:80").unwrap();
        assert_eq!(
            (v6_80.scheme, v6_80.host.as_str(), v6_80.port),
            (ProxyScheme::Http, "[::1]", 80)
        );
        let v6_443 = parse_proxy("https://[::1]:443").unwrap();
        assert_eq!(
            (v6_443.scheme, v6_443.host.as_str(), v6_443.port),
            (ProxyScheme::Https, "[::1]", 443)
        );
        let leading_zero = parse_proxy("http://127.0.0.1:0080/path").unwrap();
        assert_eq!(leading_zero.port, 80);

        for missing in [
            "http://h",
            "https://h",
            "http://[::1]",
            "https://[::1]",
            "http://h:",
            "http://[::1]:",
            "http://user:80@host",
            "https://user:443@host",
            "http://host/path:80",
            "http://host?p=:80",
            "http://host#frag:80",
        ] {
            assert!(parse_proxy(missing).is_err(), "expected Err for {missing}");
        }
    }

    #[test]
    fn connect_host_strips_ipv6_brackets_while_url_format_keeps_them() {
        let p = parse_proxy("http://u:p@[::1]:8080").unwrap();
        assert_eq!(p.host, "[::1]");
        assert_eq!(p.connect_host(), "::1");
        assert!(p.connect_host().parse::<std::net::IpAddr>().is_ok());
        assert_eq!(proxy_to_arg(&p), "http://u:p@[::1]:8080");

        let v4 = parse_proxy("http://127.0.0.1:8080").unwrap();
        assert_eq!(v4.connect_host(), "127.0.0.1");
        let dns = parse_proxy("https://proxy.example.com:443").unwrap();
        assert_eq!(dns.connect_host(), "proxy.example.com");
    }
}
