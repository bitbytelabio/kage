//! The target an engine connects to.

use std::fmt;

use url::Url;

use crate::WireError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    /// 80 for http, 443 for https.
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

/// `scheme://host:port`; `host` holds an IPv6 address without brackets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Parses `http(s)://host[:port][/path]`; the path is ignored.
    pub fn parse(input: &str) -> Result<Endpoint, WireError> {
        let bad = |why: &str| WireError::Endpoint(format!("invalid endpoint {input:?}: {why}"));
        let trimmed = input.trim();
        let (scheme, rest) = match trimmed.split_once("://") {
            Some((s, rest)) if s.eq_ignore_ascii_case("http") => (Scheme::Http, rest),
            Some((s, rest)) if s.eq_ignore_ascii_case("https") => (Scheme::Https, rest),
            _ => return Err(bad("scheme must be http or https")),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(bad("userinfo is not allowed"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(|| bad("unclosed '['"))?;
            match after {
                "" => (host, None),
                _ => match after.strip_prefix(':') {
                    Some(p) => (host, Some(p)),
                    None => return Err(bad("unexpected text after ']'")),
                },
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => {
                    if h.contains(':') {
                        return Err(bad("IPv6 addresses must be bracketed"));
                    }
                    (h, Some(p))
                }
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return Err(bad("missing host"));
        }
        let port = match port {
            None => scheme.default_port(),
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| bad("invalid port"))?,
        };
        Ok(Endpoint {
            scheme,
            host: host.to_owned(),
            port,
        })
    }

    fn host_display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `host:port` with the port always present (IPv6 bracketed): a connection or TLS target.
    pub fn target(&self) -> String {
        format!("{}:{}", self.host_display(), self.port)
    }

    /// `host[:port]`, omitting the scheme's default port.
    pub fn authority(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host_display()
        } else {
            format!("{}:{}", self.host_display(), self.port)
        }
    }

    /// The URL of its root.
    pub fn url(&self) -> Result<Url, WireError> {
        Url::parse(&self.to_string())
            .map_err(|e| WireError::Endpoint(format!("invalid endpoint {self}: {e}")))
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}:{}",
            self.scheme.as_str(),
            self.host_display(),
            self.port
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forms() {
        let e = Endpoint::parse("https://h").unwrap();
        assert_eq!(
            (e.scheme, e.host.as_str(), e.port),
            (Scheme::Https, "h", 443)
        );
        assert_eq!(e.authority(), "h");
        let e = Endpoint::parse("http://h:8080/x?y").unwrap();
        assert_eq!((e.port, e.authority()), (8080, "h:8080".to_owned()));
        assert_eq!(e.url().unwrap().as_str(), "http://h:8080/");
        let e = Endpoint::parse("https://[::1]:8443").unwrap();
        assert_eq!(e.url().unwrap().as_str(), "https://[::1]:8443/");
        assert_eq!(e.host, "::1");
        assert_eq!(e.to_string(), "https://[::1]:8443");
        assert_eq!(
            Endpoint::parse("https://h:443").unwrap().to_string(),
            "https://h:443"
        );
    }

    #[test]
    fn rejects_bad_scheme() {
        let err = Endpoint::parse("ftp://x").unwrap_err().to_string();
        assert_eq!(
            err,
            "invalid endpoint \"ftp://x\": scheme must be http or https"
        );
    }
}
