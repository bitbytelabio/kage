//! Client/server connection metadata and the per-connection context.

use std::fmt;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use uuid::Uuid;

/// Client-side TCP connection metadata.
#[derive(Debug)]
pub struct ClientConn {
    /// 16-byte UUIDv4 identifying the client connection (used by pace marks).
    pub id: [u8; 16],
    /// Client peer address.
    pub remote_addr: Option<SocketAddr>,
    /// Whether TLS MITM was established on this connection.
    pub tls: AtomicBool,
    /// ALPN protocol negotiated on this connection (`""`, `"h2"`, `"http/1.1"`).
    pub negotiated_protocol: Mutex<String>,
    /// Connect to upstream before issuing leaf cert (default `true`).
    pub upstream_cert: AtomicBool,
}

impl ClientConn {
    pub fn new(remote_addr: Option<SocketAddr>) -> Self {
        Self {
            id: Uuid::new_v4().into_bytes(),
            remote_addr,
            tls: AtomicBool::new(false),
            negotiated_protocol: Mutex::new(String::new()),
            upstream_cert: AtomicBool::new(true),
        }
    }

    pub fn id_string(&self) -> String {
        Uuid::from_bytes(self.id).to_string()
    }

    pub fn is_tls(&self) -> bool {
        self.tls.load(Ordering::Relaxed)
    }

    pub fn set_tls(&self, v: bool) {
        self.tls.store(v, Ordering::Relaxed);
    }

    pub fn negotiated_protocol(&self) -> String {
        self.negotiated_protocol
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_negotiated_protocol(&self, proto: String) {
        *self
            .negotiated_protocol
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = proto;
    }

    pub fn upstream_cert(&self) -> bool {
        self.upstream_cert.load(Ordering::Relaxed)
    }

    pub fn set_upstream_cert(&self, v: bool) {
        self.upstream_cert.store(v, Ordering::Relaxed);
    }
}

/// Upstream server connection metadata.
#[derive(Debug)]
pub struct ServerConn {
    pub id: [u8; 16],
    pub address: String,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
}

impl ServerConn {
    pub fn new(
        address: String,
        local_addr: Option<SocketAddr>,
        remote_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().into_bytes(),
            address,
            local_addr,
            remote_addr,
        }
    }
}

/// Connection context shared by all flows on one client connection.
#[derive(Debug)]
pub struct ConnContext {
    pub client_conn: Arc<ClientConn>,
    pub server_conn: Mutex<Option<Arc<ServerConn>>>,
    pub intercept: AtomicBool,
    pub flow_count: AtomicU32,
    /// The client's TLS ClientHello on a MITM connection, mirrored by every upstream TLS dial
    /// made for this connection.
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) client_hello: OnceLock<crate::fingerprint::hello::HelloSpec>,
    /// The client's raw ClientHello records, their JA4 and their identity.
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) client_hello_raw: OnceLock<HelloCapture>,
    /// The client's HTTP/2 preface as `H2Spec` JSON and its akamai string.
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) client_h2: OnceLock<(String, String)>,
    /// Set for connections served by `Proxy::serve_tunnel`: how to dial the tunnel's target
    /// again through its front end.
    pub(crate) tunnel_dial: OnceLock<TunnelDial>,
}

/// The client's ClientHello as captured on a MITM connection.
#[cfg(feature = "browser-fingerprint")]
#[derive(Debug)]
pub(crate) struct HelloCapture {
    pub(crate) raw: Vec<u8>,
    pub(crate) ja4: String,
    /// `HelloSpec::identity` of the hello.
    pub(crate) identity: String,
}

/// A tunnel's re-dial through its front end (`Proxy::serve_tunnel`).
pub(crate) struct TunnelDial(pub(crate) crate::TunnelDialFn);

impl fmt::Debug for TunnelDial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TunnelDial")
    }
}

impl ConnContext {
    pub fn new(client_conn: Arc<ClientConn>) -> Self {
        Self {
            client_conn,
            server_conn: Mutex::new(None),
            intercept: AtomicBool::new(false),
            flow_count: AtomicU32::new(0),
            #[cfg(feature = "browser-fingerprint")]
            client_hello: OnceLock::new(),
            #[cfg(feature = "browser-fingerprint")]
            client_hello_raw: OnceLock::new(),
            #[cfg(feature = "browser-fingerprint")]
            client_h2: OnceLock::new(),
            tunnel_dial: OnceLock::new(),
        }
    }

    pub fn id(&self) -> [u8; 16] {
        self.client_conn.id
    }

    pub fn set_server_conn(&self, conn: Arc<ServerConn>) {
        *self.server_conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
    }

    #[cfg(feature = "browser-fingerprint")]
    pub(crate) fn client_hello(&self) -> Option<&crate::fingerprint::hello::HelloSpec> {
        self.client_hello.get()
    }

    /// The client's TLS (and, once seen, HTTP/2) fingerprint on a MITM connection; `None`
    /// until its ClientHello was parsed.
    #[cfg(feature = "browser-fingerprint")]
    pub fn client_fingerprint(&self) -> Option<crate::ClientFingerprint> {
        let hello = self.client_hello_raw.get()?;
        let (h2_spec, akamai) = match self.client_h2.get() {
            Some((spec, akamai)) => (Some(spec.clone()), akamai.clone()),
            None => (None, String::new()),
        };
        let mut key = Vec::with_capacity(hello.identity.len() + 1 + h2_spec.as_ref().map_or(0, String::len));
        key.extend_from_slice(hello.identity.as_bytes());
        key.push(0);
        key.extend_from_slice(h2_spec.as_deref().unwrap_or("").as_bytes());
        Some(crate::ClientFingerprint {
            id: crate::fingerprint::hello::sha256_hex(&key),
            raw_hello: hello.raw.clone(),
            ja4: hello.ja4.clone(),
            h2_spec,
            akamai,
        })
    }

    pub fn server_conn(&self) -> Option<Arc<ServerConn>> {
        self.server_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
