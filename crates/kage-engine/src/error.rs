//! Error types for `kage-engine`.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

/// Errors returned by CA loading, generation, or leaf signing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{} is not a regular file", path.display())]
    NotRegularFile { path: PathBuf },
    #[error("{} is not a directory", path.display())]
    NotDirectory { path: PathBuf },
    #[error("missing PEM {0} block")]
    MissingPemBlock(&'static str),
    #[error("found unknown rsa private key type in PKCS#8 wrapping")]
    UnsupportedKey,
    #[error("failed to decode CA PEM: {0}")]
    Pem(#[from] pem::PemError),
    #[error("invalid CA certificate: {source}")]
    InvalidCertificate {
        #[source]
        source: x509_parser::nom::Err<x509_parser::error::X509Error>,
    },
    /// The leaf generation this call waited on was abandoned before finishing.
    #[error("certificate generation aborted")]
    GenerationAborted,
    /// A leaf generation shared by concurrent `get_cert` callers failed with this error.
    #[error(transparent)]
    Shared(Arc<CaError>),
    #[error("{0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("{0}")]
    Rustls(#[from] rustls::Error),
}

/// Errors reported by the proxy and delivered to `Addon::request_error` / `http_connect_error`.
///
/// The protocol variants prefix their text with a keyword (`http2`, `malformed`, `head request`,
/// `Proxy Authentication Required`) unless the underlying text already carries one, so logged
/// texts always name the failure class.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    #[error("ca: {0}")]
    Ca(#[from] CaError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    UpstreamDial(String),
    /// The proxy's `ScopeGate` refused the upstream target before any dial; `code` is the
    /// embedder's control code, `message` its full text.
    #[error("blocked by policy: {message}")]
    Blocked { code: String, message: String },
    #[error(
        "{}",
        Prefixed::new(.0, "Proxy Authentication Required: ", .0.contains("Proxy Authentication Required"))
    )]
    ProxyAuthRequired(String),
    #[error(
        "{}",
        Prefixed::new(.0, "http2: protocol error: ", contains_any_ascii_ci(.0, &["http2", "http/2", "protocol error"]))
    )]
    Http2(String),
    #[error(
        "{}",
        Prefixed::new(.0, "malformed HTTP message: ", contains_any_ascii_ci(.0, &["malformed"]))
    )]
    Malformed(String),
    #[error(
        "{}",
        Prefixed::new(
            .0,
            "protocol error: received data on a head request: ",
            contains_any_ascii_ci(.0, &["head request"]),
        )
    )]
    HeadWithBody(String),
    #[error("tls: {0}")]
    Tls(String),
    #[error("websocket: {0}")]
    WebSocket(String),
    #[error("{0}")]
    Other(String),
}

/// Coarse class of a [`ProxyError`], for callers that react to the failure class rather than
/// the exact error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyErrorKind {
    /// The upstream exchange broke at the HTTP protocol level: an HTTP/2 protocol error, a
    /// malformed HTTP message, or a body received on a HEAD request.
    Protocol,
    /// The upstream proxy demanded authentication.
    ProxyAuthRequired,
    /// Dial, I/O, TLS, WebSocket, CA, and other failures.
    Other,
}

impl ProxyError {
    /// Returns the failure class of this error.
    pub fn kind(&self) -> ProxyErrorKind {
        match self {
            Self::Http2(_) | Self::Malformed(_) | Self::HeadWithBody(_) => ProxyErrorKind::Protocol,
            Self::ProxyAuthRequired(_) => ProxyErrorKind::ProxyAuthRequired,
            Self::Ca(_)
            | Self::Io(_)
            | Self::UpstreamDial(_)
            | Self::Blocked { .. }
            | Self::Tls(_)
            | Self::WebSocket(_)
            | Self::Other(_) => ProxyErrorKind::Other,
        }
    }
}

/// Displays `text`, preceded by `prefix` unless `text` already names its failure class.
struct Prefixed<'a> {
    text: &'a str,
    prefix: Option<&'static str>,
}

impl<'a> Prefixed<'a> {
    fn new(text: &'a str, prefix: &'static str, already_named: bool) -> Self {
        Self {
            text,
            prefix: (!already_named).then_some(prefix),
        }
    }
}

impl fmt::Display for Prefixed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(prefix) = self.prefix {
            f.write_str(prefix)?;
        }
        f.write_str(self.text)
    }
}

fn contains_any_ascii_ci(text: &str, needles: &[&str]) -> bool {
    let low = text.to_ascii_lowercase();
    needles.iter().any(|n| low.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_texts_name_their_class_once() {
        let cases = [
            (
                ProxyError::Http2("GOAWAY".into()),
                "http2: protocol error: GOAWAY",
            ),
            (ProxyError::Http2("HTTP/2 reset".into()), "HTTP/2 reset"),
            (
                ProxyError::Malformed("bad".into()),
                "malformed HTTP message: bad",
            ),
            (
                ProxyError::Malformed("Malformed head".into()),
                "Malformed head",
            ),
            (
                ProxyError::HeadWithBody("x".into()),
                "protocol error: received data on a head request: x",
            ),
            (
                ProxyError::ProxyAuthRequired("Denied".into()),
                "Proxy Authentication Required: Denied",
            ),
            (
                ProxyError::ProxyAuthRequired("Proxy Authentication Required".into()),
                "Proxy Authentication Required",
            ),
        ];
        for (err, text) in cases {
            assert_eq!(err.to_string(), text);
        }
    }

    #[test]
    fn kind_classifies_by_variant() {
        assert_eq!(
            ProxyError::Malformed("x".into()).kind(),
            ProxyErrorKind::Protocol
        );
        assert_eq!(
            ProxyError::ProxyAuthRequired("x".into()).kind(),
            ProxyErrorKind::ProxyAuthRequired
        );
        // A dial error mentioning a protocol keyword is still not a protocol failure.
        assert_eq!(
            ProxyError::UpstreamDial("protocol error".into()).kind(),
            ProxyErrorKind::Other
        );
    }
}
