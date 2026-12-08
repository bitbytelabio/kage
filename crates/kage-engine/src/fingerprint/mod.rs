//! Upstream connections that present the client's own TLS and HTTP/2 fingerprint
//! (feature `browser-fingerprint`): the client's ClientHello and HTTP/2 preface are parsed and
//! replayed onto a BoringSSL client and an `http2` client.
//!
//! QUIC clients are mirrored the same way over QUIC ([`quic`]): their ClientHello, transport
//! parameters and HTTP/3 connection start. Embedded browser [`profiles`] cover the transport a
//! client did not use.
//!
//! `KAGE_BROWSER_FINGERPRINT=0` switches back to the rustls / hyper upstream at runtime.
//! `KAGE_FP_DUMP_DIR=<dir>` writes each client's raw ClientHello (`<stem>.hello.bin`) and first
//! HTTP/2 bytes (`<stem>.h2.bin`) there, and for QUIC clients the ClientHello handshake message
//! (`<stem>.quic-hello.bin`), the QUIC spec (`<stem>.quic.json`) and the first HTTP/3 control
//! stream bytes (`<stem>.h3.bin`), for fixtures and debugging.

pub(crate) mod h2client;
pub(crate) mod h2tap;
pub(crate) mod hello;
pub(crate) mod oracle;
pub(crate) mod profiles;
pub(crate) mod public;
pub(crate) mod quic;
pub(crate) mod quicspec;
pub(crate) mod tls;

use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Whether upstream connections mirror the client (default on).
pub(crate) fn enabled() -> bool {
    static ENABLED: LazyLock<bool> = LazyLock::new(|| {
        std::env::var("KAGE_BROWSER_FINGERPRINT").map_or(true, |v| v != "0" && v != "false")
    });
    *ENABLED
}

/// Debug capture of raw client bytes into `KAGE_FP_DUMP_DIR`.
#[derive(Debug, Clone)]
pub(crate) struct Dump {
    stem: PathBuf,
}

impl Dump {
    /// A dump target named after `sni` and the current time, or `None` when dumping is off.
    pub(crate) fn new(sni: &str) -> Option<Self> {
        static DIR: LazyLock<Option<PathBuf>> =
            LazyLock::new(|| std::env::var_os("KAGE_FP_DUMP_DIR").map(PathBuf::from));
        let dir = DIR.as_ref()?;
        let name: String = sni
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Some(Self {
            stem: dir.join(format!("{name}-{nanos}")),
        })
    }

    /// Writes `bytes` to `<stem>.<ext>.bin`; failures are logged, never fatal.
    pub(crate) fn write(&self, ext: &str, bytes: &[u8]) {
        self.write_ext(&format!("{ext}.bin"), bytes);
    }

    /// Writes `bytes` to `<stem>.<suffix>`; failures are logged, never fatal.
    pub(crate) fn write_ext(&self, suffix: &str, bytes: &[u8]) {
        // Not `with_extension`: the SNI part contains dots.
        let mut path = self.stem.clone().into_os_string();
        path.push(format!(".{suffix}"));
        let path = PathBuf::from(path);
        if let Err(err) = std::fs::write(&path, bytes) {
            tracing::debug!("KAGE_FP_DUMP_DIR write {}: {err}", path.display());
        }
    }
}
