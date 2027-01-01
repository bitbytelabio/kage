#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kage_engine::{
    Addon, BodyStream, Breakpoint, BreakpointFuture, CaError, ClientConn,
    DEFAULT_STREAM_LARGE_BODIES, DIRECT_REQUEST_BODY, Flow, MAX_SSE_BUFFER, Proxy, ProxyError,
    ProxyOptions, SelfSignCa, SseParser, Verdict, dial_http_connect_upstream, dial_socks5_upstream,
};
use kage_scope::{BoxFuture, GateError, Route, ScopeGate};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::handshake::server::{Request as WsReq, Response as WsResp};
use x509_parser::oid_registry::Oid;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kage-engine-test-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn start_proxy(proxy: Arc<Proxy>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy local addr");
    let p = Arc::clone(&proxy);
    let handle = tokio::spawn(async move {
        let _ = p.serve_listener(listener).await;
    });
    (addr, handle)
}

fn tls_client_config_for_ca_pem(ca_pem: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let parsed = pem::parse_many(ca_pem).expect("parse ca pem");
    for block in parsed {
        if block.tag() == "CERTIFICATE" {
            roots
                .add(rustls_pki_types::CertificateDer::from(
                    block.into_contents(),
                ))
                .expect("add root cert");
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn make_self_signed_origin_tls(host: &str, alpn: &[&[u8]]) -> (Arc<rustls::ServerConfig>, Vec<u8>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![host.to_owned()]).expect("origin cert");
    let cert_der = cert.der().clone();
    let cert_pem = cert.pem().into_bytes();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server single cert");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    (Arc::new(cfg), cert_pem)
}

async fn connect_tunnel(proxy_addr: SocketAddr, target: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write connect");
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.expect("read connect resp");
        assert!(n > 0, "unexpected EOF reading CONNECT response");
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    (stream, head)
}

async fn read_raw_http_response(stream: &mut TcpStream) -> (u16, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await.expect("read http resp");
        assert!(n > 0, "EOF before headers");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("parse status");
    let content_len: Option<usize> = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("content-length") {
            v.trim().parse().ok()
        } else {
            None
        }
    });
    let is_chunked = head.lines().any(|l| {
        let Some((k, v)) = l.split_once(':') else {
            return false;
        };
        k.eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    });
    let mut body = buf[header_end..].to_vec();
    if let Some(len) = content_len {
        while body.len() < len {
            let n = stream.read(&mut tmp).await.expect("read body");
            assert!(n > 0, "EOF before Content-Length");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    } else if is_chunked {
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let mut decoded = Vec::new();
        let mut pos = 0;
        loop {
            let rel = body[pos..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("chunk size line");
            let size_line = std::str::from_utf8(&body[pos..pos + rel]).expect("utf8 chunk size");
            let size_hex = size_line.split(';').next().unwrap().trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).expect("hex chunk size");
            pos += rel + 2;
            if chunk_len == 0 {
                break;
            }
            decoded.extend_from_slice(&body[pos..pos + chunk_len]);
            pos += chunk_len + 2;
        }
        body = decoded;
    } else {
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    }
    (status, head, body)
}

#[test]
fn ca_generate_permissions_ekus_pkcs1_and_non_rsa_rejection() {
    let dir = TempDirGuard(unique_temp_dir("ca-gen"));
    let ca = SelfSignCa::open(&dir.0).expect("generate CA");

    let ca_pem_path = dir.0.join("kage-ca.pem");
    let cert_pem_path = dir.0.join("kage-ca-cert.pem");

    assert!(ca_pem_path.exists());
    assert!(cert_pem_path.exists());
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        2,
        "only the key and the cert file"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ca_pem_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "kage-ca.pem must be 0600");
    }

    let cert_pem = fs::read(&cert_pem_path).unwrap();

    let (_, x509) = x509_parser::parse_x509_certificate(ca.root_cert_der().as_ref())
        .expect("parse generated root cert");
    let rdns: Vec<(String, String)> = x509
        .subject()
        .iter_attributes()
        .map(|a| (a.attr_type().to_id_string(), a.as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(
        rdns,
        vec![
            ("2.5.4.10".to_owned(), "Kage".to_owned()),
            ("2.5.4.3".to_owned(), "Kage CA".to_owned()),
        ],
        "DN order must be O before CN"
    );

    let bc = x509.basic_constraints().unwrap().unwrap();
    assert!(bc.value.ca);

    let ku = x509.key_usage().unwrap().unwrap().value;
    assert!(ku.key_cert_sign());
    assert!(ku.crl_sign());

    let eku = x509.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth);
    assert!(eku.client_auth);
    assert!(eku.email_protection);
    assert!(eku.time_stamping);
    assert!(eku.code_signing);
    let other_oids: Vec<String> = eku.other.iter().map(Oid::to_id_string).collect();
    assert!(other_oids.contains(&"1.3.6.1.4.1.311.2.1.22".to_owned()));
    assert!(other_oids.contains(&"1.3.6.1.4.1.311.10.3.3".to_owned()));
    assert!(other_oids.contains(&"2.16.840.1.113730.4.1".to_owned()));

    // Verify PKCS#1 RSA key fallback works regardless of PEM label.
    let raw_ca = fs::read(&ca_pem_path).unwrap();
    let blocks = pem::parse_many(&raw_ca).unwrap();
    assert_eq!(blocks.len(), 2);
    // Extract inner PKCS#1 RSAPrivateKey OCTET STRING from PKCS#8 PrivateKeyInfo and re-encode
    // with an arbitrary label ("CUSTOM RSA KEY") to confirm label-agnostic PKCS#1 fallback.
    let pkcs8_der = blocks[0].contents();
    // Standard RSA PKCS#8 header is 26 bytes before the inner SEQUENCE (0x30 0x82 ...).
    let pkcs1_start = pkcs8_der
        .windows(3)
        .enumerate()
        .skip(4)
        .find_map(|(i, w)| {
            if w[0] == 0x04 && w[1] == 0x82 {
                // OCTET STRING with 2-byte length
                Some(i + 4)
            } else {
                None
            }
        })
        .expect("locate inner PKCS#1 OCTET STRING");
    let pkcs1_pem = pem::encode(&pem::Pem::new(
        "CUSTOM RSA KEY",
        pkcs8_der[pkcs1_start..].to_vec(),
    ));
    let pkcs1_dir = TempDirGuard(unique_temp_dir("ca-pkcs1"));
    let mut pkcs1_combined = pkcs1_pem;
    pkcs1_combined.push_str(&String::from_utf8_lossy(&cert_pem));
    fs::write(pkcs1_dir.0.join("kage-ca.pem"), pkcs1_combined).unwrap();
    let ca_pkcs1 = SelfSignCa::open(&pkcs1_dir.0).expect("PKCS#1 RSA key must load");
    assert_eq!(ca_pkcs1.root_cert_der(), ca.root_cert_der());
    let _ = ca_pkcs1
        .dummy_cert("pkcs1.test")
        .expect("sign with PKCS#1 CA");

    // Non-RSA (ECDSA) key must be rejected.
    let ecdsa_dir = TempDirGuard(unique_temp_dir("ca-ecdsa"));
    let ecdsa_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ecdsa_combined = ecdsa_kp.serialize_pem();
    ecdsa_combined.push_str(&String::from_utf8_lossy(&cert_pem));
    fs::write(ecdsa_dir.0.join("kage-ca.pem"), ecdsa_combined).unwrap();
    let err = SelfSignCa::open(&ecdsa_dir.0).expect_err("non-RSA CA must be rejected");
    assert!(
        matches!(err, CaError::UnsupportedKey),
        "expected UnsupportedKey, got {err:?}"
    );
}

#[tokio::test]
async fn ca_loads_legacy_dir_untouched_and_serves_tls() {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artex_ca");
    let dir = TempDirGuard(unique_temp_dir("legacy-ca-compat"));

    for (src, dst) in [
        ("mitmproxy-ca.pem", "kage-ca.pem"),
        ("mitmproxy-ca-cert.pem", "kage-ca-cert.pem"),
    ] {
        fs::copy(fixture_dir.join(src), dir.0.join(dst)).expect("copy legacy CA file");
    }

    // First verify mode tightening from 0644 -> 0600 without changing file bytes.
    let key_file = dir.0.join("kage-ca.pem");
    let before_bytes: Vec<Vec<u8>> = ["kage-ca.pem", "kage-ca-cert.pem"]
        .iter()
        .map(|f| fs::read(dir.0.join(f)).unwrap())
        .collect();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let _ca_tighten = SelfSignCa::open(&dir.0).expect("open legacy CA for tighten");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Record mtimes once 0600 is set; reopening must not touch mtime or bytes of any file.
    let mtimes_before: Vec<_> = ["kage-ca.pem", "kage-ca-cert.pem"]
        .iter()
        .map(|f| fs::metadata(dir.0.join(f)).unwrap().modified().unwrap())
        .collect();

    std::thread::sleep(Duration::from_millis(20));

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ca_root_path: Some(dir.0.clone()),
        ..ProxyOptions::default()
    })
    .expect("proxy with legacy CA");

    let after_bytes: Vec<Vec<u8>> = ["kage-ca.pem", "kage-ca-cert.pem"]
        .iter()
        .map(|f| fs::read(dir.0.join(f)).unwrap())
        .collect();
    let mtimes_after: Vec<_> = ["kage-ca.pem", "kage-ca-cert.pem"]
        .iter()
        .map(|f| fs::metadata(dir.0.join(f)).unwrap().modified().unwrap())
        .collect();

    assert_eq!(before_bytes, after_bytes, "CA file bytes must not change");
    assert_eq!(
        mtimes_before, mtimes_after,
        "CA file mtimes must not change"
    );

    // Spin up TLS origin and verify rustls client trusting ONLY the legacy kage-ca-cert.pem
    // accepts our dynamically issued leaf cert through the MITM proxy!
    let (origin_tls, _) = make_self_signed_origin_tls("compat.test", &[b"http/1.1"]);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_acceptor = TlsAcceptor::from(origin_tls);
    let origin_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = origin_listener.accept().await {
            let tls = origin_acceptor.accept(tcp).await.unwrap();
            let io = TokioIo::new(tls);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"legacy-ca-ok"),
                        )))
                    }),
                )
                .await;
        }
    });

    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    {
        let (tunnel, head) = tokio::time::timeout(
            Duration::from_secs(10),
            connect_tunnel(proxy_addr, &origin_addr.to_string()),
        )
        .await
        .expect("connect timeout");
        assert!(head.starts_with("HTTP/1.1 200"), "unexpected head: {head}");

        let ca_cert_pem = fs::read(dir.0.join("kage-ca-cert.pem")).unwrap();
        let client_cfg = tls_client_config_for_ca_pem(&ca_cert_pem);
        let connector = TlsConnector::from(client_cfg);
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(ServerName::try_from("compat.test").unwrap(), tunnel),
        )
        .await
        .expect("tls timeout")
        .expect("rustls verify leaf signed by legacy CA");

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_request(
                Request::builder()
                    .uri("/check")
                    .header("Host", "compat.test")
                    .header("Connection", "close")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            ),
        )
        .await
        .expect("request timeout")
        .unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"legacy-ca-ok");
        drop(sender);
        conn_task.abort();
    }

    proxy.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), proxy_task).await;
    origin_task.abort();
}

#[test]
fn ca_lru_bounded_singleflight_and_leaf_fields() {
    let ca = Arc::new(SelfSignCa::new_memory().expect("memory ca"));

    // Concurrent singleflight deduplication: 16 threads request the same host simultaneously.
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let ca = Arc::clone(&ca);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            ca.get_cert("singleflight.example").unwrap().cert[0]
                .as_ref()
                .to_vec()
        }));
    }
    let certs: Vec<Vec<u8>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for c in &certs[1..] {
        assert_eq!(c, &certs[0], "singleflight must return identical leaf cert");
    }

    // Verify leaf fields: O before CN, serverAuth+clientAuth, no KeyUsage, AKI on, DNS vs IP vs empty SAN.
    let (_, leaf_x509) = x509_parser::parse_x509_certificate(&certs[0]).unwrap();
    let rdns: Vec<(String, String)> = leaf_x509
        .subject()
        .iter_attributes()
        .map(|a| (a.attr_type().to_id_string(), a.as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(
        rdns,
        vec![
            ("2.5.4.10".to_owned(), "Kage".to_owned()),
            ("2.5.4.3".to_owned(), "singleflight.example".to_owned()),
        ]
    );
    assert!(
        leaf_x509.key_usage().unwrap().is_none(),
        "no KeyUsage on leaf"
    );
    let eku = leaf_x509.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth && eku.client_auth);
    assert!(
        leaf_x509
            .extensions()
            .iter()
            .any(|e| e.oid.to_id_string() == "2.5.29.35"),
        "AKI extension must be present"
    );

    // IP SAN
    let ip_leaf = ca.dummy_cert("127.0.0.1").unwrap();
    let (_, ip_x509) = x509_parser::parse_x509_certificate(ip_leaf.cert[0].as_ref()).unwrap();
    let san = ip_x509.subject_alternative_name().unwrap().unwrap().value;
    assert!(matches!(
        san.general_names.first(),
        Some(x509_parser::extensions::GeneralName::IPAddress(b)) if *b == [127, 0, 0, 1]
    ));

    // Empty SNI -> DNS SAN [""] per ADR-034
    let empty_leaf = ca.dummy_cert("").unwrap();
    let (_, empty_x509) = x509_parser::parse_x509_certificate(empty_leaf.cert[0].as_ref()).unwrap();
    let empty_san = empty_x509
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value;
    assert!(matches!(
        empty_san.general_names.first(),
        Some(x509_parser::extensions::GeneralName::DNSName(""))
    ));

    // LRU bounded to 100 entries.
    for i in 0..120 {
        let _ = ca.get_cert(&format!("host-{i}.example")).unwrap();
    }
    assert_eq!(ca.cache_len(), 100);
}

#[tokio::test]
async fn direct_request_returns_400_plain_body() {
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(
            format!("GET /direct HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();

    let (status, head, body) = read_raw_http_response(&mut stream).await;
    assert_eq!(status, 400);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/plain; charset=utf-8"),
        "head: {head}"
    );
    assert_eq!(body, DIRECT_REQUEST_BODY.as_bytes());

    proxy.close();
    let _ = proxy_task.await;
}

#[tokio::test]
async fn plain_http_keep_alive_across_two_hosts() {
    async fn spawn_origin(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: Request<Incoming>| async move {
                                let out = format!(
                                    "{}:{}",
                                    String::from_utf8_lossy(tag),
                                    req.uri().path()
                                );
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::from(out),
                                )))
                            }),
                        )
                        .await;
                });
            }
        });
        (addr, h)
    }

    let (addr_a, task_a) = spawn_origin(b"originA").await;
    let (addr_b, task_b) = spawn_origin(b"originB").await;

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req1 = format!(
        "GET http://{addr_a}/first HTTP/1.1\r\nHost: {addr_a}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(req1.as_bytes()).await.unwrap();
    let (s1, _, b1) = read_raw_http_response(&mut stream).await;
    assert_eq!(s1, 200);
    assert_eq!(&b1[..], b"originA:/first");

    // Second request on the SAME proxy TCP connection targets a DIFFERENT host (ADR-034 fix!).
    let req2 = format!(
        "GET http://{addr_b}/second HTTP/1.1\r\nHost: {addr_b}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req2.as_bytes()).await.unwrap();
    let (s2, _, b2) = read_raw_http_response(&mut stream).await;
    assert_eq!(s2, 200);
    assert_eq!(&b2[..], b"originB:/second");

    proxy.close();
    let _ = proxy_task.await;
    task_a.abort();
    task_b.abort();
}

/// Answers every `route` call with `decision` (`Err(code)` blocks with that code) and records
/// each `(network, addr)` it was asked about.
struct FixedGate {
    decision: Result<Route, String>,
    seen: Mutex<Vec<(String, String)>>,
}

impl ScopeGate for FixedGate {
    fn route(&self, network: String, addr: String) -> BoxFuture<'static, Result<Route, GateError>> {
        self.seen.lock().unwrap().push((network, addr));
        let res = self.decision.clone().map_err(|code| GateError::Blocked {
            code: code.clone(),
            message: code,
        });
        Box::pin(async move { res })
    }
}

fn fixed_gate(decision: Result<Route, String>) -> Arc<FixedGate> {
    Arc::new(FixedGate {
        decision,
        seen: Mutex::new(Vec::new()),
    })
}

/// Records `(code, text)` of every `Blocked` error and the text of any other connect error.
#[derive(Default)]
struct ConnectErrorAddon {
    errors: Mutex<Vec<(Option<String>, String)>>,
}

impl Addon for ConnectErrorAddon {
    fn http_connect_error(&self, _flow: &Flow, err: &ProxyError) {
        let code = match err {
            ProxyError::Blocked { code, .. } => Some(code.clone()),
            _ => None,
        };
        self.errors.lock().unwrap().push((code, err.to_string()));
    }
}

#[tokio::test]
async fn scope_gate_pins_direct_dials_and_refuses_blocked() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = origin.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async move {
                            let out = format!("origin:{}", req.uri().path());
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(out),
                            )))
                        }),
                    )
                    .await;
            });
        }
    });
    let port = origin_addr.port();

    // A pinned route sends the unresolvable name to the pinned loopback address.
    let pin_gate = fixed_gate(Ok(Route::Pinned(vec![
        std::net::Ipv4Addr::LOCALHOST.into(),
    ])));
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        scope_gate: Some(Arc::clone(&pin_gate) as Arc<dyn ScopeGate>),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://pinned.invalid:{port}/p HTTP/1.1\r\nHost: pinned.invalid:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let (status, _, body) = read_raw_http_response(&mut stream).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"origin:/p");
    assert_eq!(
        *pin_gate.seen.lock().unwrap(),
        vec![("tcp".to_owned(), format!("pinned.invalid:{port}"))]
    );
    proxy.close();
    let _ = proxy_task.await;

    // A refusal fails the CONNECT before any dial.
    let block_gate = fixed_gate(Err("TARGET_RULE_BLOCKED".to_owned()));
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        scope_gate: Some(block_gate as Arc<dyn ScopeGate>),
        ..ProxyOptions::default()
    })
    .unwrap();
    let addon = Arc::new(ConnectErrorAddon::default());
    proxy.add_addon(Arc::clone(&addon) as Arc<dyn Addon>);
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let accepts_before = accepts.load(Ordering::SeqCst);
    let (_stream, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 502"), "head: {head}");
    let errors = addon.errors.lock().unwrap().clone();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].0.as_deref(), Some("TARGET_RULE_BLOCKED"));
    assert!(
        errors[0].1.starts_with("blocked by policy: "),
        "{}",
        errors[0].1
    );
    assert_eq!(accepts.load(Ordering::SeqCst), accepts_before);
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

struct ProtoRecordAddon {
    protos: Mutex<Vec<(String, String, String)>>,
}

impl Addon for ProtoRecordAddon {
    fn response(&self, flow: &mut Flow) {
        let ct = flow
            .response
            .as_ref()
            .map(|r| r.header.get("Content-Type"))
            .unwrap_or_default();
        self.protos.lock().unwrap().push((
            flow.request.url.path().to_owned(),
            flow.request.proto.clone(),
            ct,
        ));
    }
}

#[tokio::test]
async fn https_mitm_h1_h2_sniffing_passthrough_and_dead_connect() {
    let (origin_tls, origin_cert_pem) =
        make_self_signed_origin_tls("dual.test", &[b"h2", b"http/1.1"]);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_acceptor = TlsAcceptor::from(origin_tls);

    // Fake raw gzip bytes (must NOT be auto-decompressed by proxy).
    let raw_gz: &'static [u8] = &[0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];

    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            let acceptor = origin_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| p.to_vec())
                    .unwrap_or_default();
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/gzip" {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("Content-Encoding", "gzip")
                                .header("Content-Type", "application/octet-stream")
                                .body(Full::new(Bytes::from_static(raw_gz)))
                                .unwrap(),
                        )
                    } else if req.uri().path() == "/sniff" {
                        // Omit Content-Type so proxy runs WHATWG DetectContentType.
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(
                                    b"<!doctype html><html><body>ok</body></html>",
                                )))
                                .unwrap(),
                        )
                    } else {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("Content-Type", "text/plain")
                                .body(Full::new(Bytes::from_static(b"h2-ok")))
                                .unwrap(),
                        )
                    }
                });
                let io = TokioIo::new(tls);
                if alpn.as_slice() == b"h2" {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let addon = Arc::new(ProtoRecordAddon {
        protos: Mutex::new(Vec::new()),
    });
    proxy.add_addon(addon.clone());

    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();

    // 1. HTTP/1.1 MITM: raw gzip body + WHATWG Content-Type sniffing.
    {
        let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("dual.test").unwrap(), tunnel)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let r1 = sender
            .send_request(
                Request::builder()
                    .uri("/gzip")
                    .header("Host", "dual.test")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.headers().get("content-encoding").unwrap(), "gzip");
        let b1 = r1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            &b1[..],
            raw_gz,
            "raw gzip bytes must pass through untouched"
        );

        let r2 = sender
            .send_request(
                Request::builder()
                    .uri("/sniff")
                    .header("Host", "dual.test")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r2.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        let _ = r2.into_body().collect().await.unwrap();
    }

    // 2. HTTP/2 MITM (ALPN h2) -> proto "HTTP/2.0".
    {
        let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("dual.test").unwrap(), tunnel)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let r = sender
            .send_request(
                Request::builder()
                    .uri("https://dual.test/h2")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"h2-ok");
    }

    let recorded = addon.protos.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|(p, proto, _)| p == "/gzip" && proto == "HTTP/1.1"),
        "recorded: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|(p, proto, ct)| p == "/sniff" && proto == "HTTP/1.1" && ct.is_empty()),
        "recorded: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|(p, proto, _)| p == "/h2" && proto == "HTTP/2.0"),
        "recorded: {recorded:?}"
    );

    // 3. Passthrough mode presents origin cert directly (client trusts origin cert, NOT proxy CA).
    proxy.set_should_intercept_rule(Arc::new(|_| false));
    {
        let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let client_cfg = tls_client_config_for_ca_pem(&origin_cert_pem);
        let tls = TlsConnector::from(client_cfg)
            .connect(ServerName::try_from("dual.test").unwrap(), tunnel)
            .await
            .expect("passthrough must serve origin cert directly");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let r = sender
            .send_request(
                Request::builder()
                    .uri("/passthrough")
                    .header("Host", "dual.test")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // 4. Dead target CONNECT -> 502 Bad Gateway.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let (_s, head) = connect_tunnel(proxy_addr, &dead_addr.to_string()).await;
    assert!(
        head.starts_with("HTTP/1.1 502"),
        "dead target CONNECT must return 502, got: {head}"
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

struct ServerGoneAddon {
    gone: Arc<Notify>,
}

impl Addon for ServerGoneAddon {
    fn server_disconnected(&self, _conn: &kage_engine::ConnContext) {
        self.gone.notify_one();
    }
}

#[tokio::test]
async fn https_mitm_h2_redials_after_upstream_goaway() {
    let (origin_tls, _) = make_self_signed_origin_tls("goaway.test", &[b"h2"]);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_acceptor = TlsAcceptor::from(origin_tls);
    let accepted = Arc::new(AtomicUsize::new(0));

    // Every origin connection serves one request, then closes gracefully (GOAWAY NO_ERROR).
    let accepted_origin = Arc::clone(&accepted);
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            accepted_origin.fetch_add(1, Ordering::SeqCst);
            let acceptor = origin_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let served = Arc::new(Notify::new());
                let served_svc = Arc::clone(&served);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let served = Arc::clone(&served_svc);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        served.notify_one();
                        let body = if body.is_empty() {
                            Bytes::from_static(b"first")
                        } else {
                            body
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc);
                tokio::pin!(conn);
                tokio::select! {
                    _ = conn.as_mut() => return,
                    () = served.notified() => {}
                }
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let gone = Arc::new(Notify::new());
    proxy.add_addon(Arc::new(ServerGoneAddon {
        gone: Arc::clone(&gone),
    }));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();

    let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("goaway.test").unwrap(), tunnel)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let r1 = sender
        .send_request(
            Request::builder()
                .uri("https://goaway.test/first")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b1[..], b"first");

    tokio::time::timeout(Duration::from_secs(5), gone.notified())
        .await
        .expect("kage must see the upstream connection close");

    let r2 = sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("https://goaway.test/second")
                .body(Full::new(Bytes::from_static(b"replayed")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.status(),
        StatusCode::OK,
        "request after upstream GOAWAY must be resent on a fresh connection"
    );
    let b2 = r2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b2[..], b"replayed");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

struct ThresholdAddon {
    response_hooks: Mutex<Vec<(String, bool, usize)>>,
    stream_mod_paths: Mutex<Vec<(String, bool, Option<usize>)>>,
}

impl Addon for ThresholdAddon {
    fn response(&self, flow: &mut Flow) {
        let len = flow
            .response
            .as_ref()
            .and_then(|r| r.body.as_deref())
            .map_or(0, <[u8]>::len);
        self.response_hooks.lock().unwrap().push((
            flow.request.url.path().to_owned(),
            flow.stream,
            len,
        ));
    }

    fn stream_response_modifier(&self, flow: &Flow, body: BodyStream) -> BodyStream {
        let len = flow
            .response
            .as_ref()
            .and_then(|r| r.body.as_ref())
            .map(Vec::len);
        self.stream_mod_paths.lock().unwrap().push((
            flow.request.url.path().to_owned(),
            flow.stream,
            len,
        ));
        body
    }
}

#[tokio::test]
async fn stream_large_bodies_exact_5mib_threshold() {
    assert_eq!(DEFAULT_STREAM_LARGE_BODIES, 5 << 20);
    let below_size = DEFAULT_STREAM_LARGE_BODIES - 1;
    let exact_size = DEFAULT_STREAM_LARGE_BODIES;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = origin_listener.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| async move {
                            let size = if req.uri().path() == "/exact" {
                                exact_size
                            } else {
                                below_size
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("Content-Type", "application/octet-stream")
                                    .body(Full::new(Bytes::from(vec![b'x'; size])))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let addon = Arc::new(ThresholdAddon {
        response_hooks: Mutex::new(Vec::new()),
        stream_mod_paths: Mutex::new(Vec::new()),
    });
    proxy.add_addon(addon.clone());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    for (path, expected_len) in [("/below", below_size), ("/exact", exact_size)] {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{origin_addr}{path} HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let (status, _, body) = read_raw_http_response(&mut s).await;
        assert_eq!(status, 200);
        assert_eq!(body.len(), expected_len);
    }

    // Wait briefly for post-response flow teardown.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let hooks = addon.response_hooks.lock().unwrap().clone();
    assert_eq!(hooks, vec![("/below".to_owned(), false, below_size)]);

    let stream_mods = addon.stream_mod_paths.lock().unwrap().clone();
    assert!(
        stream_mods.contains(&("/exact".to_owned(), true, None)),
        "exact 5MiB must switch flow.stream = true: {stream_mods:?}"
    );
    assert!(
        stream_mods.contains(&("/below".to_owned(), false, Some(below_size))),
        "5MiB-1 must stay buffered and visible to addons: {stream_mods:?}"
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

struct SseAddon {
    started: AtomicBool,
    ended: Arc<Notify>,
    end_count: AtomicUsize,
    events: Mutex<Vec<(String, String, String)>>,
}

impl Addon for SseAddon {
    fn sse_start(&self, _flow: &mut Flow) {
        self.started.store(true, Ordering::SeqCst);
    }

    fn sse_message(&self, flow: &Flow) {
        if let Some(sse) = &flow.sse {
            let guard = sse.events.lock().unwrap();
            if let Some(ev) = guard.last() {
                self.events.lock().unwrap().push((
                    ev.event.clone(),
                    ev.data.clone(),
                    ev.id.clone(),
                ));
            }
        }
    }

    fn sse_end(&self, _flow: &Flow) {
        self.end_count.fetch_add(1, Ordering::SeqCst);
        self.ended.notify_waiters();
    }
}

#[tokio::test]
async fn sse_crlf_parser_and_drop_fires_sse_end() {
    // 1. WHATWG §9.2.6 parser behavior with CRLF input and single-leading-space stripping.
    let mut parser = SseParser::new();
    let parsed =
        parser.feed(b"data: a\r\n\r\nevent: x\ndata:  b \nid: 7\n\n: c\ndata\n\ndata: tail");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].event, "message");
    assert_eq!(parsed[0].data, "a");
    assert_eq!(parsed[1].event, "x");
    assert_eq!(parsed[1].data, " b ");
    assert_eq!(parsed[1].id, "7");
    let tail = parser.flush().expect("tail event");
    assert_eq!(tail.event, "message");
    assert_eq!(tail.data, "tail");

    // 2. Live SSE through proxy where client disconnects mid-stream -> sse_end MUST fire (ADR-034).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        if let Ok((stream, _)) = origin_listener.accept().await {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|_req: Request<Incoming>| async {
                        let stream = futures_util::stream::unfold(0u8, |state| async move {
                            match state {
                                0 => Some((
                                    Ok::<_, std::io::Error>(Frame::data(Bytes::from_static(
                                        b"event: ping\ndata: one\nid: 1\n\ndata: two\n\n",
                                    ))),
                                    1,
                                )),
                                1 => {
                                    // Keep stream open until client disconnects.
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    None
                                }
                                _ => None,
                            }
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("Content-Type", "text/event-stream")
                                .body(StreamBody::new(stream))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let ended = Arc::new(Notify::new());
    let addon = Arc::new(SseAddon {
        started: AtomicBool::new(false),
        ended: Arc::clone(&ended),
        end_count: AtomicUsize::new(0),
        events: Mutex::new(Vec::new()),
    });
    proxy.add_addon(addon.clone());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("GET http://{origin_addr}/events HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    // Read until we have seen "data: two\n\n" from the proxy, then abruptly drop the client socket.
    let mut received = Vec::new();
    let mut tmp = [0u8; 1024];
    while !String::from_utf8_lossy(&received).contains("data: two\n\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp))
            .await
            .expect("sse read timeout")
            .unwrap();
        assert!(n > 0);
        received.extend_from_slice(&tmp[..n]);
    }
    drop(client);

    tokio::time::timeout(Duration::from_secs(3), ended.notified())
        .await
        .expect("sse_end must fire on client disconnect");
    assert!(addon.started.load(Ordering::SeqCst));
    assert_eq!(addon.end_count.load(Ordering::SeqCst), 1);
    let evs = addon.events.lock().unwrap().clone();
    assert_eq!(
        evs,
        vec![
            ("ping".to_owned(), "one".to_owned(), "1".to_owned()),
            ("message".to_owned(), "two".to_owned(), String::new()),
        ]
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

struct WsAddon {
    starts: AtomicUsize,
    ends: Arc<Notify>,
    end_count: AtomicUsize,
    mutate_client_msg: bool,
    /// A client message reading `drop-me` is marked dropped instead of mutated.
    drop_client_msg: bool,
    seen: Mutex<Vec<(bool, String)>>,
}

impl Addon for WsAddon {
    fn websocket_start(&self, _flow: &Flow) {
        self.starts.fetch_add(1, Ordering::SeqCst);
    }

    fn websocket_message(&self, flow: &Flow) {
        if let Some(ws) = &flow.websocket {
            let mut guard = ws.messages.lock().unwrap();
            if let Some(last) = guard.last_mut() {
                let text = String::from_utf8_lossy(&last.content).into_owned();
                self.seen.lock().unwrap().push((last.from_client, text));
                if self.drop_client_msg && last.from_client && last.content == b"drop-me" {
                    last.dropped = true;
                } else if self.mutate_client_msg && last.from_client {
                    last.content = b"hooked-before-forward".to_vec();
                }
            }
        }
    }

    fn websocket_end(&self, _flow: &Flow) {
        self.end_count.fetch_add(1, Ordering::SeqCst);
        self.ends.notify_waiters();
    }
}

#[tokio::test]
async fn websocket_plain_via_connect_and_wss_inside_mitm() {
    // 1. Plain WS origin behind CONNECT (verifies client headers are forwarded).
    let plain_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ph_clone = Arc::clone(&plain_headers);
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_task = tokio::spawn(async move {
        if let Ok((stream, _)) = plain_listener.accept().await {
            let cb = move |req: &WsReq, resp: WsResp| {
                let mut g = ph_clone.lock().unwrap();
                for (k, v) in req.headers() {
                    g.push((
                        k.as_str().to_ascii_lowercase(),
                        v.to_str().unwrap_or("").to_owned(),
                    ));
                }
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, cb)
                .await
                .expect("accept plain ws");
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_text() {
                    let reply = format!("echo:{}", msg.to_text().unwrap());
                    let _ = ws.send(WsMessage::Text(reply.into())).await;
                } else if msg.is_close() {
                    break;
                }
            }
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let ws_end_notify = Arc::new(Notify::new());
    let addon = Arc::new(WsAddon {
        starts: AtomicUsize::new(0),
        ends: Arc::clone(&ws_end_notify),
        end_count: AtomicUsize::new(0),
        mutate_client_msg: true,
        drop_client_msg: true,
        seen: Mutex::new(Vec::new()),
    });
    proxy.add_addon(addon.clone());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // Plain WS through CONNECT tunnel.
    {
        let (tunnel, head) = connect_tunnel(proxy_addr, &plain_addr.to_string()).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let req = http::Request::builder()
            .uri(format!("ws://{plain_addr}/chat"))
            .header("Host", plain_addr.to_string())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("X-Client-Only", "forwarded")
            .body(())
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tunnel)
            .await
            .expect("plain ws handshake");
        // A dropped message never reaches the origin, so the first echo is of the next one.
        ws.send(WsMessage::Text("drop-me".into())).await.unwrap();
        ws.send(WsMessage::Text("orig".into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply.to_text().unwrap(), "echo:hooked-before-forward");
        let _ = ws.close(None).await;
    }

    tokio::time::timeout(Duration::from_secs(3), ws_end_notify.notified())
        .await
        .expect("plain ws end");
    assert!(
        plain_headers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "x-client-only" && v == "forwarded"),
        "plain WS via CONNECT forwards the client's headers: {:?}",
        plain_headers.lock().unwrap()
    );

    // 2. WSS inside TLS MITM (verifies custom headers forwarded, handshake headers stripped).
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"http/1.1"]);
    let wss_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let wh_clone = Arc::clone(&wss_headers);
    let wss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wss_addr = wss_listener.local_addr().unwrap();
    let wss_host = format!("localhost:{}", wss_addr.port());
    let wss_acceptor = TlsAcceptor::from(origin_tls);
    let wss_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = wss_listener.accept().await {
            let acceptor = wss_acceptor.clone();
            let wh_inner = Arc::clone(&wh_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let cb = move |req: &WsReq, resp: WsResp| {
                    let mut g = wh_inner.lock().unwrap();
                    for (k, v) in req.headers() {
                        g.push((
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_owned(),
                        ));
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tls, cb).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() {
                        let reply = format!("wss:{}", msg.to_text().unwrap());
                        let _ = ws.send(WsMessage::Text(reply.into())).await;
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });

    {
        let (tunnel, head) = connect_tunnel(proxy_addr, &wss_host).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let ca_pem = proxy.ca().root_cert_pem().into_bytes();
        let tls = TlsConnector::from(tls_client_config_for_ca_pem(&ca_pem))
            .connect(ServerName::try_from("localhost").unwrap(), tunnel)
            .await
            .unwrap();
        let req = http::Request::builder()
            .uri(format!("wss://{wss_host}/ws"))
            .header("Host", &wss_host)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("X-Custom-Wss", "kept")
            .body(())
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls)
            .await
            .expect("wss handshake");
        ws.send(WsMessage::Text("hi".into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply.to_text().unwrap(), "wss:hooked-before-forward");
        let _ = ws.close(None).await;
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        wss_headers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "x-custom-wss" && v == "kept"),
        "WSS must forward custom headers: {:?}",
        wss_headers.lock().unwrap()
    );
    assert_eq!(addon.starts.load(Ordering::SeqCst), 2);
    assert_eq!(addon.end_count.load(Ordering::SeqCst), 2);

    proxy.close();
    let _ = proxy_task.await;
    plain_task.abort();
    wss_task.abort();
}

#[tokio::test]
async fn upstream_http_proxy_percent_encoded_auth_and_407_mapping() {
    // 1. Mock upstream HTTP proxy that validates exact percent-encoded Proxy-Authorization
    //    and returns 407 on `/need-auth`.
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("u:p%40w")
    );
    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_auth);
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = up_listener.accept().await {
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.ends_with(b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let text = String::from_utf8_lossy(&buf);
                let first_line = text.lines().next().unwrap_or("");
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("proxy-authorization")
                    {
                        seen.lock().unwrap().push(v.trim().to_owned());
                    }
                }
                if first_line.contains("need-auth") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                } else if first_line.starts_with("CONNECT ") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    // Read simple HTTP/1.1 request and reply.
                    let mut req_buf = [0u8; 2048];
                    let _ = stream.read(&mut req_buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nvia-up!")
                        .await;
                }
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        upstream: Some(format!("http://u:p%40w@{up_addr}")),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // Request 1: plain HTTP goes via upstream HTTP CONNECT (since Proxy-Auth is sent on CONNECT)
    // and verifies exact percent-encoded auth header.
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        b"GET http://target.example:80/ok HTTP/1.1\r\nHost: target.example\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let (s1, _, b1) = read_raw_http_response(&mut c1).await;
    assert_eq!(s1, 200);
    assert_eq!(&b1[..], b"via-up!");
    assert!(
        seen_auth
            .lock()
            .unwrap()
            .iter()
            .any(|a| a == &expected_auth),
        "expected {expected_auth}, got {:?}",
        seen_auth.lock().unwrap()
    );

    // Request 2: upstream returns 407 -> proxy maps to 407 with Proxy-Authenticate + body "\n".
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(
        b"GET http://need-auth.example:80/x HTTP/1.1\r\nHost: need-auth.example\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let (s2, h2, b2) = read_raw_http_response(&mut c2).await;
    assert_eq!(s2, 407);
    assert!(
        h2.contains("Proxy-Authenticate: Basic realm=\"proxy\"")
            || h2
                .to_ascii_lowercase()
                .contains("proxy-authenticate: basic realm=\"proxy\""),
        "missing Proxy-Authenticate in {h2}"
    );
    assert_eq!(&b2[..], b"\n");

    proxy.close();
    let _ = proxy_task.await;
    up_task.abort();
}

#[tokio::test]
async fn upstream_socks5_methods_no_user_error_auth_and_502_on_dial_failure() {
    // 1. Mock SOCKS5 server selecting method 0x02 (user/pass).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nsocks5-ok")
                .await;
        }
    });

    let offered_methods = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let om_clone = Arc::clone(&offered_methods);
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = socks_listener.accept().await {
            let om = Arc::clone(&om_clone);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                om.lock().unwrap().push(methods);
                // Always select username/password auth (0x02).
                let _ = s.write_all(&[0x05, 0x02]).await;
                let mut auth_hdr = [0u8; 2];
                if s.read_exact(&mut auth_hdr).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; auth_hdr[1] as usize];
                if s.read_exact(&mut u).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if s.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut p = vec![0u8; plen[0] as usize];
                if s.read_exact(&mut p).await.is_err() {
                    return;
                }
                let ok = u == b"alice" && p == b"secret";
                let _ = s.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await;
                if !ok {
                    return;
                }
                // Read CONNECT request.
                let mut req_hdr = [0u8; 4];
                if s.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                let target = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        s.read_exact(&mut ip).await.unwrap();
                        s.read_exact(&mut port).await.unwrap();
                        format!(
                            "{}.{}.{}.{}:{}",
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            u16::from_be_bytes(port)
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        s.read_exact(&mut len).await.unwrap();
                        let mut host = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        s.read_exact(&mut host).await.unwrap();
                        s.read_exact(&mut port).await.unwrap();
                        format!(
                            "{}:{}",
                            String::from_utf8_lossy(&host),
                            u16::from_be_bytes(port)
                        )
                    }
                    _ => return,
                };
                if let Ok(mut target_stream) = TcpStream::connect(&target).await {
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut target_stream).await;
                }
            });
        }
    });

    // A. Direct dial_socks5_upstream without userinfo when server chooses 0x02 -> "invalid username/password".
    let no_user_url = url::Url::parse(&format!("socks5://{socks_addr}")).unwrap();
    let err = match dial_socks5_upstream(&no_user_url, &origin_addr.to_string()).await {
        Ok(_) => panic!("expected invalid username/password error"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("invalid username/password"),
        "unexpected error: {err}"
    );
    assert_eq!(offered_methods.lock().unwrap()[0], vec![0x00, 0x02]);

    // B. Proxy with authenticated SOCKS5 upstream succeeds.
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        upstream: Some(format!("socks5://alice:secret@{socks_addr}")),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    c.write_all(
        format!(
            "GET http://{origin_addr}/s5 HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (status, _, body) = read_raw_http_response(&mut c).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"socks5-ok");
    proxy.close();
    let _ = proxy_task.await;

    // C. Proxy with dead SOCKS5 upstream returns clean 502 Bad Gateway (ADR-034: never panics!).
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let proxy2 = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        upstream: Some(format!("socks5://{dead_addr}")),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy2_addr, proxy2_task) = start_proxy(Arc::clone(&proxy2)).await;
    let mut c2 = TcpStream::connect(proxy2_addr).await.unwrap();
    c2.write_all(
        b"GET http://example.test/x HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let (s2, _, _) = read_raw_http_response(&mut c2).await;
    assert_eq!(s2, 502, "dead SOCKS5 upstream must return clean 502");

    let (_s3, h3) = connect_tunnel(proxy2_addr, "example.test:443").await;
    assert!(
        h3.starts_with("HTTP/1.1 502"),
        "CONNECT via dead SOCKS5 upstream must return clean 502, got: {h3}"
    );

    proxy2.close();
    let _ = proxy2_task.await;
    socks_task.abort();
    origin_task.abort();
}

// ---------------------------------------------------------------- Security Regression Tests (P1/P2)

#[tokio::test]
async fn connect_disconnect_guard_lives_until_https_tunnel_closes() {
    // P1-1: Addon::client_disconnected MUST NOT fire when hyper finishes the CONNECT upgrade;
    // it must stay alive for the entire HTTPS MITM tunnel so per-client state (e.g. pace mark) persists.
    struct LifecycleAddon {
        disconnected: Arc<AtomicUsize>,
        disconnected_during_https: Arc<AtomicUsize>,
        inner_seen: Arc<AtomicUsize>,
        disconnect_notify: Arc<Notify>,
    }
    impl Addon for LifecycleAddon {
        fn request_headers(&self, flow: &mut Flow) {
            if flow.request.method != "CONNECT" {
                self.inner_seen.fetch_add(1, Ordering::SeqCst);
                self.disconnected_during_https
                    .store(self.disconnected.load(Ordering::SeqCst), Ordering::SeqCst);
            }
        }
        fn client_disconnected(&self, _client: &ClientConn) {
            self.disconnected.fetch_add(1, Ordering::SeqCst);
            self.disconnect_notify.notify_waiters();
        }
    }

    let tmp = TempDirGuard(unique_temp_dir("connect-guard"));
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[]);
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_ln.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(origin_tls);
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from_static(b"mitm-alive")))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ca_root_path: Some(tmp.0.clone()),
        ssl_insecure: true,
        ..ProxyOptions::default()
    })
    .unwrap();
    let disconnected = Arc::new(AtomicUsize::new(0));
    let disconnected_during_https = Arc::new(AtomicUsize::new(99));
    let inner_seen = Arc::new(AtomicUsize::new(0));
    let disconnect_notify = Arc::new(Notify::new());
    proxy.add_addon(Arc::new(LifecycleAddon {
        disconnected: Arc::clone(&disconnected),
        disconnected_during_https: Arc::clone(&disconnected_during_https),
        inner_seen: Arc::clone(&inner_seen),
        disconnect_notify: Arc::clone(&disconnect_notify),
    }));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let authority = format!("localhost:{}", origin_addr.port());
    {
        let (tcp, head) = connect_tunnel(proxy_addr, &authority).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let tls_cfg = tls_client_config_for_ca_pem(proxy.ca().root_cert_pem().as_bytes());
        let connector = TlsConnector::from(tls_cfg);
        let tls = tokio::time::timeout(
            Duration::from_secs(5),
            connector.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .expect("tls timeout")
        .expect("tls handshake");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/check")
            .header("Host", &authority)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("req timeout")
            .expect("req ok");
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"mitm-alive");
        assert_eq!(inner_seen.load(Ordering::SeqCst), 1);
        assert_eq!(
            disconnected_during_https.load(Ordering::SeqCst),
            0,
            "client_disconnected must NOT fire before inner HTTPS request runs"
        );
        assert_eq!(
            disconnected.load(Ordering::SeqCst),
            0,
            "client_disconnected must NOT fire while HTTPS tunnel is still open"
        );
        drop(sender);
        conn_task.abort();
    }

    // After closing the client TLS socket, `client_disconnected` must fire once.
    if disconnected.load(Ordering::SeqCst) == 0 {
        let _ = tokio::time::timeout(Duration::from_secs(3), disconnect_notify.notified()).await;
    }
    assert_eq!(
        disconnected.load(Ordering::SeqCst),
        1,
        "client_disconnected must fire once after HTTPS tunnel closes"
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn plain_http_keep_alive_switches_upstream_proxy_mid_connection() {
    // P1-2: Switching `set_upstream_proxy` mid-keep-alive on the SAME host must re-dial through
    // the new upstream proxy instead of reusing the previously cached direct TCP connection.
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_ln.local_addr().unwrap();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_bg = Arc::clone(&origin_hits);
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let hits = Arc::clone(&origin_hits_bg);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(move |_req: Request<Incoming>| {
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(format!("origin-{n}"))))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    // Minimal upstream HTTP CONNECT proxy counting tunnel dials.
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap();
    let up_connects = Arc::new(AtomicUsize::new(0));
    let up_connects_bg = Arc::clone(&up_connects);
    let up_task = tokio::spawn(async move {
        while let Ok((mut cli, _)) = up_ln.accept().await {
            let cnt = Arc::clone(&up_connects_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match cli.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                cnt.fetch_add(1, Ordering::SeqCst);
                let Ok(mut dst) = TcpStream::connect(&target).await else {
                    let _ = cli.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                if cli
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut cli, &mut dst).await;
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let use_upstream = Arc::new(AtomicBool::new(false));
    let use_up_cb = Arc::clone(&use_upstream);
    let up_url = url::Url::parse(&format!("http://{up_addr}")).unwrap();
    proxy.set_upstream_proxy(Arc::new(move |_| {
        if use_up_cb.load(Ordering::SeqCst) {
            Ok(Some(up_url.clone()))
        } else {
            Ok(None)
        }
    }));

    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();

    // Request 1: direct (no upstream proxy).
    c.write_all(
        format!(
            "GET http://{origin_addr}/one HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: keep-alive\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (s1, _, b1) = tokio::time::timeout(Duration::from_secs(5), read_raw_http_response(&mut c))
        .await
        .expect("req1 timeout");
    assert_eq!(s1, 200);
    assert_eq!(&b1[..], b"origin-1");
    assert_eq!(up_connects.load(Ordering::SeqCst), 0);

    // Switch dynamic upstream proxy ON mid-connection and send Request 2 to the SAME host.
    use_upstream.store(true, Ordering::SeqCst);
    c.write_all(
        format!(
            "GET http://{origin_addr}/two HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (s2, _, b2) = tokio::time::timeout(Duration::from_secs(5), read_raw_http_response(&mut c))
        .await
        .expect("req2 timeout");
    assert_eq!(s2, 200);
    assert_eq!(&b2[..], b"origin-2");
    assert_eq!(
        up_connects.load(Ordering::SeqCst),
        1,
        "keep-alive slot must re-dial when upstream proxy changes"
    );

    proxy.close();
    let _ = proxy_task.await;
    up_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn connect_bare_ipv6_appends_443_and_upstream_rejects_crlf() {
    // P2-3: bare IPv6 `[::1]` in CONNECT authority must append `:443` (`[::1]:443`).
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let seen_target = Arc::new(Mutex::new(String::new()));
    let seen_cb = Arc::clone(&seen_target);
    proxy.set_upstream_proxy(Arc::new(move |info| {
        *seen_cb.lock().unwrap() = info.url.to_string();
        Err(ProxyError::UpstreamDial(
            "intentional test abort".to_owned(),
        ))
    }));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let (_s, head) = connect_tunnel(proxy_addr, "[::1]").await;
    assert!(head.starts_with("HTTP/1.1 502"));
    assert_eq!(seen_target.lock().unwrap().as_str(), "[::1]:443");

    proxy.close();
    let _ = proxy_task.await;

    // P2-5: `dial_http_connect_upstream` must reject CRLF/whitespace/control chars in target_addr.
    let proxy_url = url::Url::parse("http://127.0.0.1:9").unwrap();
    for bad in [
        "",
        "evil.test:443\r\nX-Injected: 1",
        "evil.test:443\nGET / HTTP/1.1",
        "evil.test:443 extra",
        "evil.test:443\0tail",
    ] {
        let err = dial_http_connect_upstream(
            &proxy_url,
            bad,
            &kage_engine::UpstreamTlsPolicy::insecure(),
        )
        .await
        .err()
        .expect("CRLF/whitespace target_addr must be rejected");
        assert!(
            matches!(err, ProxyError::Malformed(_)),
            "expected Malformed for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn sse_parser_caps_buffer_against_unbounded_event() {
    // P2-4: Hostile origin streaming > MAX_SSE_BUFFER without `\n\n` must not OOM; parser caps
    // buffer length <= MAX_SSE_BUFFER and recovers cleanly on the next `\n\n` boundary.
    let mut parser = SseParser::new();
    let chunk = vec![b'A'; 1024 * 1024];
    for _ in 0..10 {
        let evs = parser.feed(&chunk);
        assert!(evs.is_empty());
        assert!(
            parser.buffered_len() <= MAX_SSE_BUFFER,
            "buffered_len {} exceeded MAX_SSE_BUFFER {}",
            parser.buffered_len(),
            MAX_SSE_BUFFER
        );
    }
    assert_eq!(parser.buffered_len(), 0);
    // Split `\n` + `\n` across chunks recovers cleanly and parses the next event.
    assert!(parser.feed(b"\n").is_empty());
    let recovered = parser.feed(b"\ndata: recovered-after-cap\n\n");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].data, "recovered-after-cap");
}

type BpFn = Box<dyn Fn(&mut Flow) -> Verdict + Send + Sync>;

/// Breakpoint that applies synchronous closures after yielding once.
struct FnBreakpoint {
    req: BpFn,
    resp: BpFn,
}

impl Breakpoint for FnBreakpoint {
    fn request<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            (self.req)(flow)
        })
    }

    fn response<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            (self.resp)(flow)
        })
    }
}

#[tokio::test]
async fn breakpoint_edits_request_drops_and_rewrites_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = l.local_addr().unwrap();
    let hits_srv = Arc::clone(&hits);
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let bp = req
                                .headers()
                                .get("x-bp")
                                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                                .unwrap_or_default();
                            async move {
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::from(format!("x-bp={bp}")),
                                )))
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let get = |path: &str| {
        format!("GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n")
    };

    // (a) Request edit reaches upstream.
    proxy.set_breakpoint(Some(Arc::new(FnBreakpoint {
        req: Box::new(|f| {
            f.request.header.set("X-Bp", "1");
            Verdict::Forward
        }),
        resp: Box::new(|_| Verdict::Forward),
    })));
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(get("/a").as_bytes()).await.unwrap();
    let (status, _, body) = read_raw_http_response(&mut s).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"x-bp=1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // (b) Dropped request: 502, upstream never sees it.
    proxy.set_breakpoint(Some(Arc::new(FnBreakpoint {
        req: Box::new(|_| Verdict::Drop),
        resp: Box::new(|_| Verdict::Forward),
    })));
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(get("/b").as_bytes()).await.unwrap();
    let (status, _, body) = read_raw_http_response(&mut s).await;
    assert_eq!(status, 502);
    assert!(body.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // (c) Response body edit reaches the client with a matching Content-Length.
    proxy.set_breakpoint(Some(Arc::new(FnBreakpoint {
        req: Box::new(|_| Verdict::Forward),
        resp: Box::new(|f| {
            if let Some(r) = f.response.as_mut() {
                r.body = Some(b"edited".to_vec());
            }
            Verdict::Forward
        }),
    })));
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(get("/c").as_bytes()).await.unwrap();
    let (status, head, body) = read_raw_http_response(&mut s).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"edited");
    assert!(
        head.to_ascii_lowercase().contains("content-length: 6"),
        "head: {head}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    proxy.set_breakpoint(None);
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// Records `(url, proto)` of every completed flow.
struct UrlProtoAddon {
    seen: Mutex<Vec<(String, String)>>,
}

impl Addon for UrlProtoAddon {
    fn response(&self, flow: &mut Flow) {
        self.seen
            .lock()
            .unwrap()
            .push((flow.request.url.to_string(), flow.request.proto.clone()));
    }
}

/// Wires a virtual QUIC client to `Proxy::serve_quic`; returns the client endpoint and the
/// serve task.
fn quic_pair(
    proxy: &Arc<Proxy>,
    authority: &str,
) -> (
    quinn::Endpoint,
    SocketAddr,
    tokio::task::JoinHandle<kage_engine::QuicOutcome>,
) {
    let client: SocketAddr = "10.0.0.1:50000".parse().unwrap();
    let proxy_local: SocketAddr = "10.0.0.2:443".parse().unwrap();
    let (c2p_tx, c2p_rx) = tokio::sync::mpsc::channel::<Bytes>(512);
    let (ep, to_client) = kage_quic::testing::virtual_client(
        client,
        Arc::new(move |_, b| {
            let _ = c2p_tx.try_send(b);
        }),
    );
    let io = kage_engine::QuicClientIo {
        rx: c2p_rx,
        tx: Arc::new(move |b| {
            let _ = to_client.send((proxy_local, b));
        }),
    };
    let resolve = proxy.udp_resolver(authority.to_owned());
    let p = Arc::clone(proxy);
    let authority = authority.to_owned();
    let task = tokio::spawn(async move {
        p.serve_quic(
            client,
            proxy_local,
            authority,
            kage_engine::Headers::new(),
            resolve,
            io,
        )
        .await
    });
    (ep, proxy_local, task)
}

#[tokio::test]
async fn quic_mitm_forwards_http3_and_relays_other_alpn() {
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .body(Bytes::from(format!("origin saw {}", req.uri.path())))
            .unwrap()
    });
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".into(),
        ..ProxyOptions::default()
    })
    .unwrap();
    let addon = Arc::new(UrlProtoAddon {
        seen: Mutex::new(Vec::new()),
    });
    proxy.add_addon(addon.clone());
    let authority = format!("localhost:{}", origin.port());

    let (ep, proxy_local, task) = quic_pair(&proxy, &authority);
    let conn = kage_quic::testing::connect(&ep, proxy_local, "localhost", &[b"h3"])
        .await
        .expect("client handshake through the proxy");
    let (status, body) =
        kage_quic::testing::h3_get(conn.clone(), &format!("https://{authority}/x")).await;
    assert_eq!(status, 200);
    assert_eq!(body, "origin saw /x");
    let seen = addon.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [(format!("https://{authority}/x"), "HTTP/3".to_owned())]
    );
    conn.close(0u32.into(), b"done");
    let outcome = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("serve_quic ends with the client")
        .unwrap();
    assert!(matches!(outcome, kage_engine::QuicOutcome::Handled));

    // A client that does not offer h3 is handed back for relaying, its datagrams included.
    let (ep, proxy_local, task) = quic_pair(&proxy, &authority);
    let _connecting = kage_quic::testing::connect(&ep, proxy_local, "localhost", &[b"hq-interop"]);
    let outcome = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("serve_quic decides on the first flight")
        .unwrap();
    match outcome {
        kage_engine::QuicOutcome::Opaque { buffered, sni, .. } => {
            assert!(!buffered.is_empty());
            assert_eq!(sni.as_deref(), Some("localhost"));
        }
        kage_engine::QuicOutcome::Handled => panic!("non-h3 QUIC must be relayed"),
    }
}

type H1Client = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// HTTP/1.1 over TLS (SNI `localhost`) inside `tunnel`.
async fn h1_over_tls(tunnel: TcpStream, ca_pem: &[u8]) -> std::io::Result<H1Client> {
    let mut cfg = (*tls_client_config_for_ca_pem(ca_pem)).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tunnel)
        .await?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(sender)
}

/// One HTTPS GET through the proxy's CONNECT tunnel (HTTP/1.1 inside); returns the body.
async fn tunneled_get(proxy_addr: SocketAddr, target: &str, ca_pem: &[u8], path: &str) -> String {
    let (tunnel, head) = connect_tunnel(proxy_addr, target).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut sender = h1_over_tls(tunnel, ca_pem).await.unwrap();
    let resp = sender
        .send_request(
            Request::get(path)
                .header("host", target)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn upstream_h3_policy_upgrades_tcp_clients() {
    // An origin on one port number: HTTP/3 on UDP, HTTPS/1.1 on TCP advertising it.
    let h3 = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .body(Bytes::from(format!("h3 {}", req.uri.path())))
            .unwrap()
    });
    let port = h3.port();
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"http/1.1"]);
    let tcp = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("same port on TCP");
    let acceptor = TlsAcceptor::from(origin_tls);
    tokio::spawn(async move {
        while let Ok((s, _)) = tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .header("alt-svc", format!("h3=\":{port}\"; ma=600"))
                            .body(Full::new(Bytes::from(format!("tcp {}", req.uri().path()))))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    let target = format!("127.0.0.1:{port}");

    // alt-svc: TCP until the origin advertises h3, then HTTP/3.
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".into(),
        upstream_h3: kage_engine::UpstreamH3::AltSvc,
        ..ProxyOptions::default()
    })
    .unwrap();
    let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
    let ca = proxy.ca().root_cert_pem().into_bytes();
    assert_eq!(tunneled_get(proxy_addr, &target, &ca, "/a").await, "tcp /a");
    assert_eq!(tunneled_get(proxy_addr, &target, &ca, "/b").await, "h3 /b");
    task.abort();

    // force: HTTP/3 from the first request; off: always TCP.
    for (policy, want) in [
        (kage_engine::UpstreamH3::Force, "h3 /c"),
        (kage_engine::UpstreamH3::Off, "tcp /c"),
    ] {
        let proxy = Proxy::new(ProxyOptions {
            addr: "127.0.0.1:0".into(),
            upstream_h3: policy,
            ..ProxyOptions::default()
        })
        .unwrap();
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let ca = proxy.ca().root_cert_pem().into_bytes();
        assert_eq!(tunneled_get(proxy_addr, &target, &ca, "/c").await, want);
        task.abort();
    }
}

/// A SOCKS5 proxy like the WireGuard upstream bridge: it wants a login, and relays UDP unless
/// its tunnel is down.
struct UdpRelay {
    url: url::Url,
    /// The addresses it reached targets from.
    udp_out: Arc<Mutex<HashSet<SocketAddr>>>,
    tcp_out: Arc<Mutex<HashSet<SocketAddr>>>,
    open: Arc<AtomicUsize>,
    /// Ends every association.
    hang_up: tokio::sync::watch::Sender<bool>,
}

async fn udp_relay(tunnel_up: bool) -> UdpRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = UdpRelay {
        url: url::Url::parse(&format!("socks5h://us:token@{addr}#udp")).unwrap(),
        udp_out: Arc::default(),
        tcp_out: Arc::default(),
        open: Arc::default(),
        hang_up: tokio::sync::watch::channel(false).0,
    };
    let (udp_out, tcp_out, open, hang_up) = (
        Arc::clone(&relay.udp_out),
        Arc::clone(&relay.tcp_out),
        Arc::clone(&relay.open),
        relay.hang_up.clone(),
    );
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let (udp_out, tcp_out, open, hang_up) = (
                Arc::clone(&udp_out),
                Arc::clone(&tcp_out),
                Arc::clone(&open),
                hang_up.subscribe(),
            );
            tokio::spawn(async move {
                let (mut s, cmd, addr) = accept_socks5(s).await;
                match cmd {
                    0x01 => {
                        let mut target = TcpStream::connect(addr).await.unwrap();
                        tcp_out.lock().unwrap().insert(target.local_addr().unwrap());
                        s.write_all(&socks5_reply(0x00, addr)).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                    }
                    0x03 if tunnel_up => {
                        open.fetch_add(1, Ordering::SeqCst);
                        relay_datagrams(s, addr, &udp_out, hang_up).await;
                        open.fetch_sub(1, Ordering::SeqCst);
                    }
                    _ => s.write_all(&socks5_reply(0x04, addr)).await.unwrap(),
                }
            });
        }
    });
    relay
}

fn socks5_reply(code: u8, bound: SocketAddr) -> Vec<u8> {
    // The UDP header has the layout of a reply: RSV, RSV, FRAG for VER, REP, RSV.
    let mut reply = kage_engine::encode_udp(bound, b"");
    reply[..2].copy_from_slice(&[0x05, code]);
    reply
}

/// Logs a client in and reads its request: the command and the (IPv4) address.
async fn accept_socks5(mut s: TcpStream) -> (TcpStream, u8, SocketAddr) {
    let mut hello = [0u8; 4];
    s.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello, [0x05, 0x02, 0x00, 0x02]);
    s.write_all(&[0x05, 0x02]).await.unwrap();
    let mut login = [0u8; 10];
    s.read_exact(&mut login).await.unwrap();
    assert_eq!(&login, b"\x01\x02us\x05token");
    s.write_all(&[0x01, 0x00]).await.unwrap();
    let mut req = [0u8; 10];
    s.read_exact(&mut req).await.unwrap();
    let [0x05, cmd, 0x00, 0x01, a, b, c, d, hi, lo] = req else {
        panic!("not an IPv4 request: {req:?}");
    };
    let addr = SocketAddr::from(([a, b, c, d], u16::from_be_bytes([hi, lo])));
    (s, cmd, addr)
}

/// One UDP association for the client socket at `client`, until either side ends it.
async fn relay_datagrams(
    mut control: TcpStream,
    client: SocketAddr,
    out: &Mutex<HashSet<SocketAddr>>,
    mut hang_up: tokio::sync::watch::Receiver<bool>,
) {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    front.connect(client).await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    out.lock().unwrap().insert(back.local_addr().unwrap());
    let reply = socks5_reply(0x00, front.local_addr().unwrap());
    control.write_all(&reply).await.unwrap();
    let (mut up, mut down, mut eof) = ([0u8; 2048], [0u8; 2048], [0u8; 1]);
    loop {
        tokio::select! {
            got = front.recv(&mut up) => {
                let Ok(n) = got else { return };
                let (dst, payload) = kage_engine::decode_udp(&up[..n]).expect("a SOCKS5 datagram");
                back.send_to(payload, dst).await.unwrap();
            }
            got = back.recv_from(&mut down) => {
                let (n, src) = got.unwrap();
                let _ = front.send(&kage_engine::encode_udp(src, &down[..n])).await;
            }
            _ = control.read(&mut eof) => return,
            () = async { drop(hang_up.wait_for(|over| *over).await) } => return,
        }
    }
}

/// Who reached a [`recording_origin`].
#[derive(Default)]
struct Seen {
    udp: HashSet<SocketAddr>,
    tcp: HashSet<SocketAddr>,
}

/// An origin on one port, HTTP/3 on UDP (`h3 PATH`) and HTTPS on TCP (`tcp PATH`), that records
/// the address of every client.
async fn recording_origin() -> (SocketAddr, Arc<Mutex<Seen>>) {
    recording_front(kage_quic::testing::spawn_origin(|req| {
        Response::new(Bytes::from(format!("h3 {}", req.uri.path())))
    }))
    .await
}

/// A [`recording_origin`] whose HTTP/3 is served at `h3`; its HTTPS answers advertise that port.
async fn recording_front(h3: SocketAddr) -> (SocketAddr, Arc<Mutex<Seen>>) {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Another test may hold the UDP port of that number.
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, Arc::new(udp));
        }
    };
    let addr = tcp.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));

    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut hops: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = [0u8; 2048];
        // A client that closed its port makes the next receive fail on some systems.
        loop {
            let Ok((n, client)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            log.lock().unwrap().udp.insert(client);
            let hop = match hops.get(&client) {
                Some(hop) => Arc::clone(hop),
                None => {
                    let hop = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    hop.connect(h3).await.unwrap();
                    hops.insert(client, Arc::clone(&hop));
                    let (udp, back) = (Arc::clone(&udp), Arc::clone(&hop));
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok(n) = back.recv(&mut buf).await {
                            let _ = udp.send_to(&buf[..n], client).await;
                        }
                    });
                    hop
                }
            };
            let _ = hop.send(&buf[..n]).await;
        }
    });

    let acceptor = TlsAcceptor::from(make_self_signed_origin_tls("localhost", &[b"http/1.1"]).0);
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((s, client)) = tcp.accept().await {
            log.lock().unwrap().tcp.insert(client);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let body = Bytes::from(format!("tcp {}", req.uri().path()));
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .header("alt-svc", format!("h3=\":{}\"; ma=600", h3.port()))
                            .body(Full::new(body))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn udp_association_relays_until_the_proxy_ends_it() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut clients = HashSet::new();
        for _ in 0..3 {
            let (n, client) = echo.recv_from(&mut buf).await.unwrap();
            clients.insert(client);
            echo.send_to(&buf[..n], client).await.unwrap();
        }
        clients
    });
    let relay = udp_relay(true).await;
    let assoc = Arc::new(kage_engine::UdpAssociation::open(&relay.url).await.unwrap());
    // Dropping a pending receive loses nothing.
    for _ in 0..3 {
        let idle = tokio::time::timeout(Duration::from_millis(10), assoc.recv_from()).await;
        assert!(idle.is_err(), "nothing was sent yet");
    }
    let receiver = {
        let assoc = Arc::clone(&assoc);
        tokio::spawn(async move {
            let mut got = Vec::new();
            loop {
                match assoc.recv_from().await {
                    Ok(datagram) => got.push(datagram),
                    Err(err) => return (got, err),
                }
            }
        })
    };
    for payload in [&b"one"[..], b"two", b"three"] {
        assoc.send_to(payload, echo_addr).await.unwrap();
    }
    let clients = tokio::time::timeout(Duration::from_secs(5), echo_task)
        .await
        .expect("three datagrams arrive")
        .unwrap();
    assert_eq!(clients, *relay.udp_out.lock().unwrap());
    // The relay forwards the last echo before it hangs up.
    tokio::time::sleep(Duration::from_millis(100)).await;

    relay.hang_up.send_replace(true);
    let (got, err) = tokio::time::timeout(Duration::from_secs(5), receiver)
        .await
        .expect("the receiver ends with the association")
        .unwrap();
    let want = [&b"one"[..], b"two", b"three"].map(|p| (Bytes::from_static(p), echo_addr));
    assert_eq!(got, want);
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    let err = assoc.send_to(b"four", echo_addr).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
}

#[tokio::test]
async fn http3_dials_only_through_the_relay_and_releases_it() {
    let (origin, seen) = recording_origin().await;
    let relay = udp_relay(true).await;
    let dial = async || {
        let mut opts = kage_quic::quic::DialOptions::new(
            vec![origin],
            "localhost",
            kage_quic::quic::rustls_client_crypto(true, vec![b"h3".to_vec()]),
            Duration::from_secs(5),
        );
        opts.socket = kage_engine::h3_socket(Some(&relay.url)).unwrap();
        kage_quic::quic::dial(opts).await.expect("QUIC handshake")
    };
    let conn = dial().await;
    let url = format!("https://{origin}/x");
    let (status, body) = kage_quic::testing::h3_get(conn.clone(), &url).await;
    assert_eq!((status, &body[..]), (200, &b"h3 /x"[..]));
    assert_eq!(seen.lock().unwrap().udp, *relay.udp_out.lock().unwrap());

    // The association goes with the connection.
    assert_eq!(relay.open.load(Ordering::SeqCst), 1);
    conn.close(0u32.into(), b"done");
    drop(conn);
    tokio::time::timeout(Duration::from_secs(10), async {
        while relay.open.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the association closes after the connection");

    // And the connection with the association, long before its 30 s idle timeout.
    let conn = dial().await;
    relay.hang_up.send_replace(true);
    tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the connection fails once the relay hung up");
}

#[tokio::test]
async fn quic_mitm_reaches_the_origin_only_through_its_upstream() {
    // With the tunnel up HTTP/3 goes through it; with it down the TCP fallback still asks the
    // upstream; an ordinary proxy carries TCP only.
    for (tunnel_up, marked, want) in [
        (true, true, "h3 /x"),
        (false, true, "tcp /x"),
        (true, false, "tcp /x"),
    ] {
        let (origin, seen) = recording_origin().await;
        let relay = udp_relay(tunnel_up).await;
        let mut upstream = relay.url.clone();
        if !marked {
            upstream.set_fragment(None);
        }
        let proxy = Proxy::new(ProxyOptions {
            addr: "127.0.0.1:0".into(),
            upstream: Some(upstream.into()),
            ..ProxyOptions::default()
        })
        .unwrap();
        let (ep, proxy_local, _task) = quic_pair(&proxy, &origin.to_string());
        let conn = kage_quic::testing::connect(&ep, proxy_local, "localhost", &[b"h3"])
            .await
            .expect("client handshake through the proxy");
        let (status, body) =
            kage_quic::testing::h3_get(conn, &format!("https://localhost:{}/x", origin.port()))
                .await;
        assert_eq!((status, &body[..]), (200, want.as_bytes()));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.udp, *relay.udp_out.lock().unwrap(), "{want}");
        assert_eq!(seen.tcp, *relay.tcp_out.lock().unwrap(), "{want}");
        assert_eq!(seen.udp.is_empty(), want.starts_with("tcp"), "{want}");
    }
}

#[tokio::test]
async fn upstream_h3_for_tcp_clients_follows_the_upstream() {
    for (marked, want) in [(true, "h3 /c"), (false, "tcp /c")] {
        let (origin, seen) = recording_origin().await;
        let relay = udp_relay(true).await;
        let mut upstream = relay.url.clone();
        if !marked {
            upstream.set_fragment(None);
        }
        let proxy = Proxy::new(ProxyOptions {
            addr: "127.0.0.1:0".into(),
            upstream: Some(upstream.into()),
            upstream_h3: kage_engine::UpstreamH3::Force,
            ..ProxyOptions::default()
        })
        .unwrap();
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let ca = proxy.ca().root_cert_pem().into_bytes();
        let body = tunneled_get(proxy_addr, &origin.to_string(), &ca, "/c").await;
        assert_eq!(body, want);
        task.abort();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.udp, *relay.udp_out.lock().unwrap(), "{want}");
        assert_eq!(seen.tcp, *relay.tcp_out.lock().unwrap(), "{want}");
        assert_eq!(seen.udp.is_empty(), !marked, "{want}");
    }
}

/// The upstream that `localhost`, the name in the clients' hellos, has now; `Err` is a selector
/// that fails. Any other host, an IP too, goes direct.
type NamedRoute = Arc<Mutex<Result<Option<url::Url>, ()>>>;

fn route_localhost(proxy: &Proxy, first: Option<&url::Url>) -> NamedRoute {
    let route: NamedRoute = Arc::new(Mutex::new(Ok(first.cloned())));
    let now = Arc::clone(&route);
    proxy.set_upstream_proxy(Arc::new(move |info| {
        if !info.host.starts_with("localhost:") {
            return Ok(None);
        }
        now.lock()
            .unwrap()
            .clone()
            .map_err(|()| ProxyError::Other("no route".to_owned()))
    }));
    route
}

fn dead_upstream() -> url::Url {
    url::Url::parse("socks5h://us:token@127.0.0.1:1#udp").unwrap()
}

/// Who reached a [`one_shot_origin`], and whose request it answered, in order.
#[derive(Default)]
struct Visits {
    accepted: Vec<SocketAddr>,
    served: Vec<SocketAddr>,
}

/// An HTTPS origin that closes every connection after one answer, without announcing it; its
/// certificate as PEM.
async fn one_shot_origin() -> (SocketAddr, Vec<u8>, Arc<Mutex<Visits>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tls, cert_pem) = make_self_signed_origin_tls("localhost", &[b"http/1.1"]);
    let acceptor = TlsAcceptor::from(tls);
    let visits = Arc::new(Mutex::new(Visits::default()));
    let log = Arc::clone(&visits);
    tokio::spawn(async move {
        while let Ok((s, client)) = listener.accept().await {
            log.lock().unwrap().accepted.push(client);
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read_u8().await {
                        Ok(b) => head.push(b),
                        Err(_) => return,
                    }
                }
                log.lock().unwrap().served.push(client);
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, cert_pem, visits)
}

/// The status of a GET on `client`, whose last upstream connection may just have closed.
async fn status_after_close(client: &mut H1Client) -> StatusCode {
    // The proxy has to see the origin's close first.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let req = Request::get("/")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let status = resp.status();
    resp.into_body().collect().await.unwrap();
    status
}

/// Changes the name's route under a client connection opened while everything went direct:
/// every new upstream connection follows it.
async fn assert_redials_follow(mut client: H1Client, route: &NamedRoute, visits: &Mutex<Visits>) {
    assert_eq!(status_after_close(&mut client).await, StatusCode::OK);
    let relay = udp_relay(true).await;
    *route.lock().unwrap() = Ok(Some(relay.url.clone()));
    assert_eq!(status_after_close(&mut client).await, StatusCode::OK);
    for broken in [Err(()), Ok(Some(dead_upstream()))] {
        *route.lock().unwrap() = broken;
        assert_eq!(
            status_after_close(&mut client).await,
            StatusCode::BAD_GATEWAY
        );
    }
    let visits = visits.lock().unwrap();
    let through: Vec<bool> = visits
        .accepted
        .iter()
        .map(|from| relay.tcp_out.lock().unwrap().contains(from))
        .collect();
    assert_eq!(through, [false, true], "direct, then through the upstream");
}

#[tokio::test]
async fn connect_redials_on_the_route_in_force() {
    let (origin, _, visits) = one_shot_origin().await;
    let proxy = Proxy::new(ProxyOptions::default()).unwrap();
    let route = route_localhost(&proxy, None);
    let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
    let (tunnel, head) = connect_tunnel(proxy_addr, &origin.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let ca = proxy.ca().root_cert_pem().into_bytes();
    let client = h1_over_tls(tunnel, &ca).await.unwrap();
    assert_redials_follow(client, &route, &visits).await;
    task.abort();
}

#[tokio::test]
async fn a_front_ends_tunnel_redials_on_the_route_in_force() {
    let (origin, _, visits) = one_shot_origin().await;
    let proxy = Proxy::new(ProxyOptions::default()).unwrap();
    let route = route_localhost(&proxy, None);
    let ca = proxy.ca().root_cert_pem().into_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (served, remote) = listener.accept().await.unwrap();
    // It routes by the address (direct) unless it is told otherwise.
    let dial: kage_engine::TunnelDialFn = Arc::new(move |hint| {
        Box::pin(async move {
            let upstream = hint.and_then(|h| h.0);
            let tls = kage_engine::UpstreamTlsPolicy::insecure();
            kage_engine::dial_upstream(upstream.as_ref(), &origin.to_string(), &tls).await
        })
    });
    let upstream = dial(None).await.unwrap();
    let task = tokio::spawn(async move {
        proxy
            .serve_tunnel(
                served,
                Some(remote),
                origin.to_string(),
                kage_engine::Headers::new(),
                upstream,
                dial,
            )
            .await
    });
    let client = h1_over_tls(client, &ca).await.unwrap();
    assert_redials_follow(client, &route, &visits).await;
    task.abort();
}

#[tokio::test]
async fn a_websocket_in_a_tunnel_goes_the_tunnels_way_not_its_hosts() {
    let (origin, _, visits) = one_shot_origin().await;
    let relay = udp_relay(true).await;
    let proxy = Proxy::new(ProxyOptions::default()).unwrap();
    route_localhost(&proxy, Some(&relay.url));
    let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
    let (tunnel, _) = connect_tunnel(proxy_addr, &origin.to_string()).await;
    let ca = proxy.ca().root_cert_pem().into_bytes();
    let mut client = h1_over_tls(tunnel, &ca).await.unwrap();
    let upgrade = Request::get("/ws")
        .header("host", "unrouted.test")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Full::new(Bytes::new()))
        .unwrap();
    // The origin speaks no WebSocket; how it was reached is what counts.
    let resp = client.send_request(upgrade).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let visits = visits.lock().unwrap();
    assert_eq!(visits.served.len(), 1);
    assert!(relay.tcp_out.lock().unwrap().contains(&visits.served[0]));
    task.abort();
}

/// An HTTP/3 client of [`quic_pair`]'s proxy.
struct H3Client {
    sender: kage_quic::h3::SendRequest,
    _endpoint: quinn::Endpoint,
}

impl H3Client {
    async fn connect(proxy: &Arc<Proxy>, origin: SocketAddr) -> Self {
        let (endpoint, proxy_local, _task) = quic_pair(proxy, &origin.to_string());
        let conn = kage_quic::testing::connect(&endpoint, proxy_local, "localhost", &[b"h3"])
            .await
            .expect("client handshake through the proxy");
        let (sender, driver) = kage_quic::h3::handshake(conn, &kage_quic::h3::ClientSpec::raw())
            .await
            .expect("h3 handshake");
        tokio::spawn(driver);
        Self {
            sender,
            _endpoint: endpoint,
        }
    }

    async fn get(&self) -> (u16, Bytes) {
        let req = Request::get("https://localhost/x")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = self.sender.send(req).await.expect("h3 response");
        let status = resp.status().as_u16();
        (status, resp.into_body().collect().await.unwrap().to_bytes())
    }
}

#[tokio::test]
async fn http3_redials_on_the_route_in_force() {
    let (origin, seen) = recording_origin().await;
    let (us, jp) = (udp_relay(true).await, udp_relay(true).await);
    let proxy = Proxy::new(ProxyOptions::default()).unwrap();
    let route = route_localhost(&proxy, Some(&us.url));
    let client = H3Client::connect(&proxy, origin).await;
    assert_eq!(client.get().await, (200, Bytes::from_static(b"h3 /x")));

    // Ending the association closes the upstream connection.
    *route.lock().unwrap() = Ok(Some(jp.url.clone()));
    us.hang_up.send_replace(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.get().await, (200, Bytes::from_static(b"h3 /x")));
    assert!(!jp.udp_out.lock().unwrap().is_empty(), "the new route");

    // HTTP/3 cannot follow a route to an ordinary proxy, so TCP does.
    let mut ordinary = jp.url.clone();
    ordinary.set_fragment(None);
    *route.lock().unwrap() = Ok(Some(ordinary));
    jp.hang_up.send_replace(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.get().await, (200, Bytes::from_static(b"tcp /x")));
    assert_eq!(seen.lock().unwrap().tcp, *jp.tcp_out.lock().unwrap());

    let mut relays = us.udp_out.lock().unwrap().clone();
    relays.extend(jp.udp_out.lock().unwrap().iter());
    assert_eq!(seen.lock().unwrap().udp, relays, "never directly");
}

/// An HTTP/3 origin (`h3 PATH`) that closes its connections when the test closes the endpoint.
fn closable_h3_origin() -> quinn::Endpoint {
    let config = kage_quic::testing::server_config(&["localhost"]);
    let origin = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let serving = origin.clone();
    tokio::spawn(async move {
        while let Some(incoming) = serving.accept().await {
            tokio::spawn(async move {
                let settings = kage_quic::h3::default_server_settings();
                let conn = incoming.await.unwrap();
                let mut server = kage_quic::h3::accept(conn, settings).await.unwrap();
                while let Some(Ok((req, respond))) = server.next_request().await {
                    let body = Bytes::from(format!("h3 {}", req.uri().path()));
                    let _ = respond.send(Response::new(Full::new(body))).await;
                }
            });
        }
    });
    origin
}

/// An ordinary HTTP proxy: its URL, and the request line of every connection it was asked for.
async fn connect_proxy() -> (url::Url, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let line = head.lines().next().unwrap().to_owned();
                let target = line.split(' ').nth(1).unwrap().to_owned();
                log.lock().unwrap().push(line);
                let mut origin = TcpStream::connect(target).await.unwrap();
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut origin).await;
            });
        }
    });
    (url::Url::parse(&url).unwrap(), asked)
}

/// A client whose requests the proxy sends upstream over HTTP/3.
enum H3Upgraded {
    H3(H3Client),
    H1(H1Client),
}

impl H3Upgraded {
    async fn get(&mut self) -> (u16, Bytes) {
        let client = match self {
            Self::H3(client) => return client.get().await,
            Self::H1(client) => client,
        };
        let req = Request::get("/x")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.into_body().collect().await.unwrap().to_bytes())
    }
}

/// Counts the requests that failed upstream.
#[derive(Default)]
struct RequestErrors(AtomicUsize);

impl Addon for RequestErrors {
    fn request_error(&self, _flow: &Flow, _err: &ProxyError) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_closed_http3_upstream_goes_on_over_tcp_through_an_ordinary_proxy() {
    for h3_client in [true, false] {
        let h3 = closable_h3_origin();
        let (origin, seen) = recording_front(h3.local_addr().unwrap()).await;
        let proxy = Proxy::new(ProxyOptions {
            upstream_h3: kage_engine::UpstreamH3::Force,
            ..ProxyOptions::default()
        })
        .unwrap();
        let errors = Arc::new(RequestErrors::default());
        proxy.add_addon(errors.clone());
        let route = route_localhost(&proxy, None);
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let mut client = if h3_client {
            H3Upgraded::H3(H3Client::connect(&proxy, origin).await)
        } else {
            let (tunnel, _) = connect_tunnel(proxy_addr, &origin.to_string()).await;
            let ca = proxy.ca().root_cert_pem().into_bytes();
            H3Upgraded::H1(h1_over_tls(tunnel, &ca).await.unwrap())
        };
        let over_h3 = (200, Bytes::from_static(b"h3 /x"));
        assert_eq!(client.get().await, over_h3);

        // An open connection stays in use.
        let (ordinary, asked) = connect_proxy().await;
        *route.lock().unwrap() = Ok(Some(ordinary.clone()));
        assert_eq!(client.get().await, over_h3);
        assert!(asked.lock().unwrap().is_empty());
        let direct = seen.lock().unwrap().tcp.len();

        h3.close(0u32.into(), b"");
        tokio::time::sleep(Duration::from_millis(200)).await;
        *route.lock().unwrap() = Ok(Some(url::Url::parse("http://127.0.0.1:1").unwrap()));
        assert_eq!(client.get().await.0, 502);
        assert_eq!(errors.0.load(Ordering::SeqCst), 1);

        *route.lock().unwrap() = Ok(Some(ordinary));
        for _ in 0..2 {
            assert_eq!(client.get().await, (200, Bytes::from_static(b"tcp /x")));
        }
        assert_eq!(
            *asked.lock().unwrap(),
            [format!("CONNECT {origin} HTTP/1.1")],
            "one connection serves both"
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.tcp.len(), direct + 1);
        assert_eq!(seen.udp.len(), 1, "no other QUIC dial");
        task.abort();
    }
}

#[tokio::test]
async fn http3_on_another_port_does_not_outlive_the_targets_route() {
    let h3 = closable_h3_origin();
    let (origin, _) = recording_front(h3.local_addr().unwrap()).await;
    let proxy = Proxy::new(ProxyOptions {
        upstream_h3: kage_engine::UpstreamH3::AltSvc,
        ..ProxyOptions::default()
    })
    .unwrap();
    // A route for the HTTPS port only: the advertised one stays direct.
    let tunnel: Arc<Mutex<Option<url::Url>>> = Arc::default();
    let now = Arc::clone(&tunnel);
    let https = format!("localhost:{}", origin.port());
    proxy.set_upstream_proxy(Arc::new(move |info| {
        let routed = info.host == https;
        Ok(now.lock().unwrap().clone().filter(|_| routed))
    }));
    let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
    let ca = proxy.ca().root_cert_pem().into_bytes();
    let target = origin.to_string();
    // The first answer advertises HTTP/3.
    assert_eq!(tunneled_get(proxy_addr, &target, &ca, "/x").await, "tcp /x");
    let (io, _) = connect_tunnel(proxy_addr, &target).await;
    let mut client = H3Upgraded::H1(h1_over_tls(io, &ca).await.unwrap());
    assert_eq!(client.get().await, (200, Bytes::from_static(b"h3 /x")));

    let relay = udp_relay(true).await;
    *tunnel.lock().unwrap() = Some(relay.url.clone());
    h3.close(0u32.into(), b"");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.get().await, (200, Bytes::from_static(b"tcp /x")));
    assert_eq!(relay.tcp_out.lock().unwrap().len(), 1, "through the tunnel");
    task.abort();
}

#[tokio::test]
async fn pooled_connections_serve_only_their_own_route() {
    let (origin, seen) = recording_origin().await;
    let (us, jp) = (udp_relay(true).await, udp_relay(true).await);
    let ordinary = [&us, &jp].map(|relay| {
        let mut url = relay.url.clone();
        url.set_fragment(None);
        url
    });
    let proxy = Proxy::new(ProxyOptions::default()).unwrap();
    let route = route_localhost(&proxy, Some(&ordinary[0]));
    let client = H3Client::connect(&proxy, origin).await;
    let ok = (200, Bytes::from_static(b"tcp /x"));
    assert_eq!(client.get().await, ok);
    // The origin keeps its connections open, so this one is idle in the pool.
    *route.lock().unwrap() = Ok(Some(ordinary[1].clone()));
    assert_eq!(client.get().await, ok);
    assert_eq!(
        jp.tcp_out.lock().unwrap().len(),
        1,
        "dialed on the new route"
    );
    *route.lock().unwrap() = Err(());
    assert_eq!(client.get().await.0, 502);
    *route.lock().unwrap() = Ok(Some(ordinary[0].clone()));
    assert_eq!(client.get().await, ok);
    assert_eq!(us.tcp_out.lock().unwrap().len(), 1, "its own again");
    assert_eq!(seen.lock().unwrap().tcp.len(), 2);
}

#[tokio::test]
async fn connect_to_an_ip_waits_for_the_name_when_hosts_have_routes() {
    for intercept in [true, false] {
        let (origin, origin_cert, visits) = one_shot_origin().await;
        let relay = udp_relay(true).await;
        let proxy = Proxy::new(ProxyOptions::default()).unwrap();
        let route = route_localhost(&proxy, Some(&relay.url));
        proxy.set_host_routes(Arc::new(|| true));
        proxy.set_should_intercept_rule(Arc::new(move |_| intercept));
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let ca = if intercept {
            proxy.ca().root_cert_pem().into_bytes()
        } else {
            origin_cert
        };
        let target = origin.to_string();
        assert_eq!(tunneled_get(proxy_addr, &target, &ca, "/").await, "ok");
        assert_eq!(visits.lock().unwrap().accepted.len(), 1);

        // A late hello: the address was dialed meanwhile, but carries nothing.
        let (tunnel, _) = connect_tunnel(proxy_addr, &target).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let mut client = h1_over_tls(tunnel, &ca).await.unwrap();
        assert_eq!(status_after_close(&mut client).await, StatusCode::OK);
        {
            let (visits, relayed) = (visits.lock().unwrap(), relay.tcp_out.lock().unwrap());
            assert_eq!(visits.accepted.len(), 3);
            assert_eq!(visits.served.len(), 2);
            assert!(visits.served.iter().all(|from| relayed.contains(from)));
        }

        // Late or not, a name whose upstream is dead gets no way around it.
        *route.lock().unwrap() = Ok(Some(dead_upstream()));
        for wait in [Duration::ZERO, Duration::from_millis(800)] {
            let (tunnel, _) = connect_tunnel(proxy_addr, &target).await;
            tokio::time::sleep(wait).await;
            assert!(h1_over_tls(tunnel, &ca).await.is_err(), "{wait:?}");
        }
        assert_eq!(visits.lock().unwrap().served.len(), 2);
        task.abort();
    }
}

#[tokio::test]
async fn server_first_protocols_work_when_hosts_have_routes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            s.write_all(b"220 ready\r\n").await.unwrap();
            let mut line = [0u8; 6];
            s.read_exact(&mut line).await.unwrap();
            s.write_all(&line).await.unwrap();
        }
    });
    for intercept in [true, false] {
        let proxy = Proxy::new(ProxyOptions::default()).unwrap();
        route_localhost(&proxy, Some(&dead_upstream()));
        proxy.set_host_routes(Arc::new(|| true));
        proxy.set_should_intercept_rule(Arc::new(move |_| intercept));
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let (mut tunnel, _) = connect_tunnel(proxy_addr, &origin.to_string()).await;
        let mut banner = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(5), tunnel.read_exact(&mut banner))
            .await
            .expect("the address is dialed for a silent client")
            .unwrap();
        assert_eq!(&banner, b"220 ready\r\n");
        tunnel.write_all(b"HELO\r\n").await.unwrap();
        let mut echo = [0u8; 6];
        tunnel.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"HELO\r\n");
        task.abort();
    }
}

#[tokio::test]
async fn a_connect_to_an_ip_relays_other_protocols_when_hosts_have_routes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = s.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    for intercept in [true, false] {
        let proxy = Proxy::new(ProxyOptions::default()).unwrap();
        proxy.set_host_routes(Arc::new(|| true));
        proxy.set_should_intercept_rule(Arc::new(move |_| intercept));
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let (mut tunnel, _) = connect_tunnel(proxy_addr, &origin.to_string()).await;
        let binary = b"\x16\x0a\x00\x05hello";
        tunnel.write_all(binary).await.unwrap();
        let mut echo = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(3), tunnel.read_exact(&mut echo))
            .await
            .expect("not held back as an incomplete hello")
            .expect("not closed");
        assert_eq!(&echo, binary);
        task.abort();
    }
}

#[tokio::test]
async fn a_server_that_gave_up_gets_no_late_hello_by_the_address() {
    for intercept in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let heard = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.shutdown().await.unwrap();
            let mut heard = Vec::new();
            let _ = s.read_to_end(&mut heard).await;
            heard
        });
        let proxy = Proxy::new(ProxyOptions::default()).unwrap();
        route_localhost(&proxy, Some(&dead_upstream()));
        proxy.set_host_routes(Arc::new(|| true));
        proxy.set_should_intercept_rule(Arc::new(move |_| intercept));
        let (proxy_addr, task) = start_proxy(Arc::clone(&proxy)).await;
        let (tunnel, _) = connect_tunnel(proxy_addr, &origin.to_string()).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let ca = proxy.ca().root_cert_pem().into_bytes();
        assert!(h1_over_tls(tunnel, &ca).await.is_err());
        let heard = tokio::time::timeout(Duration::from_secs(5), heard)
            .await
            .expect("the proxy closes the connection")
            .unwrap();
        assert_eq!(heard, b"", "sent by the address's route");
        task.abort();
    }
}

#[test]
fn ca_parallel_dummy_certs_have_unique_positive_serials() {
    let dir = TempDirGuard(unique_temp_dir("ca-serials"));
    let ca = Arc::new(SelfSignCa::open(&dir.0).expect("open CA"));
    let mut handles = Vec::new();
    for i in 0..16 {
        let ca = Arc::clone(&ca);
        handles.push(std::thread::spawn(move || {
            let host = format!("host-{i}.example.test");
            let ck = ca.get_cert(&host).expect("get_cert");
            let (_, cert) = x509_parser::parse_x509_certificate(&ck.cert[0]).expect("parse x509");
            cert.raw_serial().to_vec()
        }));
    }
    let mut serials = std::collections::HashSet::new();
    for h in handles {
        let s = h.join().expect("thread");
        assert!(
            !s.is_empty() && s[0] & 0x80 == 0,
            "serial must be positive: {s:?}"
        );
        assert!(serials.insert(s), "duplicate X.509 serial generated");
    }
}

#[tokio::test]
async fn proxy_close_before_serve_exits_immediately() {
    let proxy = Arc::new(Proxy::new(ProxyOptions::default()).unwrap());
    proxy.close();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), proxy.serve_listener(listener))
        .await
        .expect("serve_listener must not hang when closed early")
        .expect("clean shutdown");
}

#[tokio::test]
async fn connect_tunnel_server_speaks_first_does_not_hang() {
    let banner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let banner_addr = banner_listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = banner_listener.accept().await {
            let _ = s.write_all(b"220 test-smtp ready\r\n").await;
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await
                && n > 0
            {
                let _ = s.write_all(b"250 ok\r\n").await;
            }
        }
    });

    let proxy = Arc::new(Proxy::new(ProxyOptions::default()).unwrap());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let (mut tunnel, head) = connect_tunnel(proxy_addr, &banner_addr.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut buf))
        .await
        .expect("server banner must arrive promptly without waiting for client bytes")
        .expect("read banner");
    assert_eq!(&buf[..n], b"220 test-smtp ready\r\n");

    tunnel.write_all(b"EHLO test\r\n").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut buf))
        .await
        .expect("read reply")
        .expect("reply");
    assert_eq!(&buf[..n], b"250 ok\r\n");

    proxy.close();
    let _ = proxy_task.await;
    srv_task.abort();
}

#[tokio::test]
async fn https_mitm_h2_preserves_grpc_trailers() {
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"h2"]);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(origin_tls);
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = origin_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    trailers.insert("grpc-message", http::HeaderValue::from_static("ok"));
                    let frames = vec![
                        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(
                            b"hello",
                        ))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    let body = StreamBody::new(futures_util::stream::iter(frames));
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let proxy = Arc::new(Proxy::new(ProxyOptions::default()).unwrap());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();

    let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tunnel)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::post(format!(
                "https://localhost:{}/pkg.Svc/Call",
                origin_addr.port()
            ))
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected
        .trailers()
        .expect("grpc trailers must survive MITM");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("grpc-message").unwrap(), "ok");
    assert_eq!(collected.to_bytes().as_ref(), b"hello");

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// The MITM never offers RFC 8441 Extended CONNECT (WebSocket over HTTP/2) to the client, even
/// when the origin does: kage relays WebSocket only over HTTP/1.1 Upgrade.
#[tokio::test]
async fn https_mitm_h2_never_advertises_extended_connect() {
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"h2"]);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(origin_tls);
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = origin_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"ok",
                    ))))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .enable_connect_protocol()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let proxy = Arc::new(Proxy::new(ProxyOptions::default()).unwrap());
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();

    let (tunnel, head) = connect_tunnel(proxy_addr, &origin_addr.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tunnel)
        .await
        .unwrap();
    let (send_request, conn) = h2::client::handshake(tls).await.expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // One answered request: the server SETTINGS are applied by then.
    let mut send_request = send_request.ready().await.expect("ready");
    let req = Request::get(format!("https://localhost:{}/", origin_addr.port()))
        .body(())
        .unwrap();
    let (resp, _) = send_request.send_request(req, true).expect("send");
    let resp = resp.await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        !send_request.is_extended_connect_protocol_enabled(),
        "the MITM must not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL"
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// An HTTP/1.1 origin answering `host=<Host> path=<path>`.
async fn spawn_echo_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = l.local_addr().expect("origin addr");
    let h = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async move {
                            let host = req
                                .headers()
                                .get("host")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let out = format!("host={host} path={}", req.uri().path());
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(out),
                            )))
                        }),
                    )
                    .await;
            });
        }
    });
    (addr, h)
}

async fn body_text(resp: Response<Incoming>) -> String {
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 body")
}

#[tokio::test]
async fn invisible_mode_h2c_and_reverse_listener() {
    let (origin, origin_task) = spawn_echo_origin().await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // Invisible: an origin-form request goes to its Host; one naming the proxy stays a 400.
    let origin_form =
        |host: String| format!("GET /inv HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut s = TcpStream::connect(proxy_addr).await.expect("connect");
    s.write_all(origin_form(origin.to_string()).as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_raw_http_response(&mut s).await.0,
        400,
        "invisible mode is off by default"
    );
    proxy.set_invisible(true);
    let mut s = TcpStream::connect(proxy_addr).await.expect("connect");
    s.write_all(origin_form(origin.to_string()).as_bytes())
        .await
        .expect("write");
    let (status, _, body) = read_raw_http_response(&mut s).await;
    assert_eq!(
        (status, String::from_utf8_lossy(&body).into_owned()),
        (200, format!("host={origin} path=/inv"))
    );
    let mut s = TcpStream::connect(proxy_addr).await.expect("connect");
    s.write_all(origin_form(proxy_addr.to_string()).as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_raw_http_response(&mut s).await.0,
        400,
        "a request to the proxy itself"
    );
    proxy.set_invisible(false);

    // h2c with prior knowledge on the main port.
    let tcp = TcpStream::connect(proxy_addr).await.expect("connect");
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);
    let resp = h2
        .send_request(
            Request::get(format!("http://{origin}/h2c"))
                .body(Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("h2c request");
    assert_eq!(resp.status(), 200);
    assert_eq!(body_text(resp).await, format!("host={origin} path=/h2c"));

    // Reverse listener: plain HTTP/1.1 and TLS (h2) clients reach the target, Host rewritten.
    let rl = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reverse");
    let raddr = rl.local_addr().expect("reverse addr");
    let target = kage_engine::ReverseTarget::parse(&format!("http://{origin}")).expect("target");
    let p = Arc::clone(&proxy);
    let reverse_task = tokio::spawn(async move {
        let _ = p.serve_reverse(rl, target, std::future::pending()).await;
    });
    let mut s = TcpStream::connect(raddr).await.expect("connect reverse");
    s.write_all(
        format!("GET /rev HTTP/1.1\r\nHost: {raddr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write");
    let (status, _, body) = read_raw_http_response(&mut s).await;
    assert_eq!(
        (status, String::from_utf8_lossy(&body).into_owned()),
        (200, format!("host={origin} path=/rev"))
    );

    let ca_pem = proxy.ca().root_cert_pem().into_bytes();
    let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(raddr)
        .await
        .expect("connect reverse tls");
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").expect("name"), tcp)
        .await
        .expect("reverse TLS with a leaf from the proxy CA");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(conn);
    let resp = h2
        .send_request(
            Request::get("https://localhost/tls")
                .body(Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("reverse h2 request");
    assert_eq!(body_text(resp).await, format!("host={origin} path=/tls"));

    proxy.close();
    let _ = proxy_task.await;
    let _ = reverse_task.await;
    origin_task.abort();
}

/// Requires a client certificate (any) and records the leaf it got.
#[derive(Debug)]
struct RecordingClientVerifier {
    seen: Mutex<Option<Vec<u8>>>,
}

impl rustls::server::danger::ClientCertVerifier for RecordingClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        *self.seen.lock().unwrap() = Some(end_entity.to_vec());
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// [`tunneled_get`] that reports a failed exchange as `None`.
async fn try_tunneled_get(proxy_addr: SocketAddr, target: &str, ca_pem: &[u8]) -> Option<String> {
    let fut = async {
        let (tunnel, head) = connect_tunnel(proxy_addr, target).await;
        if !head.starts_with("HTTP/1.1 200") {
            return None;
        }
        let mut cfg = (*tls_client_config_for_ca_pem(ca_pem)).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").ok()?, tunnel)
            .await
            .ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .ok()?;
        tokio::spawn(conn);
        let resp = sender
            .send_request(
                Request::get("/m")
                    .header("host", target)
                    .body(Full::new(Bytes::new()))
                    .ok()?,
            )
            .await
            .ok()?;
        if resp.status() != 200 {
            return None;
        }
        Some(body_text(resp).await)
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .ok()
        .flatten()
}

/// An HTTPS origin on localhost requiring a client certificate (recorded by the verifier);
/// returns its port, verifier, certificate PEM and task.
async fn mtls_origin() -> (
    u16,
    Arc<RecordingClientVerifier>,
    String,
    tokio::task::JoinHandle<()>,
) {
    let origin_ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("origin cert");
    let origin_pem = origin_ck.cert.pem();
    let verifier = Arc::new(RecordingClientVerifier {
        seen: Mutex::new(None),
    });
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut scfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(
            Arc::clone(&verifier) as Arc<dyn rustls::server::danger::ClientCertVerifier>
        )
        .with_single_cert(
            vec![origin_ck.cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                origin_ck.signing_key.serialize_der(),
            )),
        )
        .expect("origin tls");
    scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(scfg));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from("mtls-ok"),
                            )))
                        }),
                    )
                    .await;
            });
        }
    });

    (port, verifier, origin_pem, origin_task)
}

#[tokio::test]
async fn upstream_tls_policy_verifies_and_presents_client_certs() {
    use kage_engine::{ClientCertRule, UpstreamTlsPolicy, load_ca_bundle, load_client_cert};

    // An HTTPS origin requiring a client certificate.
    let (port, verifier, origin_pem, origin_task) = mtls_origin().await;

    let client_ck =
        rcgen::generate_simple_self_signed(vec!["kage-client".to_owned()]).expect("client cert");
    let key = load_client_cert(
        client_ck.cert.pem().as_bytes(),
        Some(client_ck.signing_key.serialize_pem().as_bytes()),
    )
    .expect("load client cert");
    assert!(load_client_cert(b"not pem", None).is_err());
    let rule = |key| ClientCertRule {
        rule: "localhost".to_owned(),
        matches: Arc::new(|t: &str| t.starts_with("localhost:")),
        key,
    };
    let roots = load_ca_bundle(origin_pem.as_bytes()).expect("origin as CA");

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();
    let target = format!("localhost:{port}");

    assert_eq!(
        try_tunneled_get(proxy_addr, &target, &ca_pem).await,
        None,
        "no client certificate"
    );
    proxy.set_upstream_tls(UpstreamTlsPolicy::new(
        true,
        roots.clone(),
        vec![rule(Arc::clone(&key))],
    ));
    assert_eq!(
        try_tunneled_get(proxy_addr, &target, &ca_pem)
            .await
            .as_deref(),
        Some("mtls-ok")
    );
    assert_eq!(
        verifier.seen.lock().unwrap().as_deref(),
        Some(client_ck.cert.der().as_ref()),
        "the origin got the configured client certificate"
    );
    proxy.set_upstream_tls(UpstreamTlsPolicy::new(
        true,
        Vec::new(),
        vec![rule(Arc::clone(&key))],
    ));
    assert_eq!(
        try_tunneled_get(proxy_addr, &target, &ca_pem).await,
        None,
        "verification rejects an unknown CA"
    );
    proxy.set_upstream_tls(UpstreamTlsPolicy::new(false, Vec::new(), vec![rule(key)]));
    assert_eq!(
        try_tunneled_get(proxy_addr, &target, &ca_pem)
            .await
            .as_deref(),
        Some("mtls-ok")
    );

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// A plain WebSocket origin echoing `echo:<text>`; `ignore_close` never answers a Close.
async fn spawn_ws_origin(ignore_close: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws origin");
    let addr = l.local_addr().expect("ws origin addr");
    let h = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(msg)) = rx.next().await {
                    if msg.is_text() {
                        let reply = format!("echo:{}", msg.to_text().unwrap());
                        let _ = tx.send(WsMessage::Text(reply.into())).await;
                    } else if msg.is_close() && ignore_close {
                        // Keep the connection open and silent.
                        std::future::pending::<()>().await;
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });
    (addr, h)
}

/// An h2c (prior knowledge) origin answering every request as gRPC with trailers.
async fn spawn_h2c_grpc_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc origin");
    let addr = l.local_addr().expect("grpc origin addr");
    let h = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    let frames = vec![
                        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"pong"))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(StreamBody::new(futures_util::stream::iter(frames)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, h)
}

#[tokio::test]
async fn h2c_client_streams_do_not_wait_on_an_open_response() {
    // `/sse` sends one event and never ends; `/x` answers at once.
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin = l.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body: http_body_util::combinators::BoxBody<
                        Bytes,
                        std::convert::Infallible,
                    > = if req.uri().path() == "/sse" {
                        let first = futures_util::stream::once(async {
                            Ok(Frame::data(Bytes::from_static(b"data: 1\n\n")))
                        });
                        BodyExt::boxed(StreamBody::new(
                            first.chain(futures_util::stream::pending()),
                        ))
                    } else {
                        BodyExt::boxed(Full::new(Bytes::from_static(b"x")))
                    };
                    let ct = if req.uri().path() == "/sse" {
                        "text/event-stream"
                    } else {
                        "text/plain"
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .header("content-type", ct)
                            .body(body)
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let tcp = TcpStream::connect(proxy_addr).await.expect("connect");
    let (h2, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .expect("h2c handshake");
    tokio::spawn(conn);
    let mut sse_sender = h2.clone();
    // Reads the event stream to its end, which never comes.
    let sse = tokio::spawn(async move {
        let resp = sse_sender
            .send_request(
                Request::get(format!("http://{origin}/sse"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .expect("sse response");
        let _ = resp.into_body().collect().await;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut x_sender = h2.clone();
    let resp = tokio::time::timeout(
        Duration::from_secs(2),
        x_sender.send_request(
            Request::get(format!("http://{origin}/x"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        ),
    )
    .await
    .expect("`/x` is not stuck behind `/sse`")
    .expect("`/x` response");
    assert_eq!(resp.status(), 200);
    assert!(!sse.is_finished(), "the event stream is still open");
    sse.abort();
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn requests_without_a_user_agent_go_upstream_without_one() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin = l.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let ua = req
                        .headers()
                        .get("user-agent")
                        .map_or("<none>".to_owned(), |v| v.to_str().unwrap_or("").to_owned());
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(ua))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let mut s = TcpStream::connect(proxy_addr).await.expect("connect");
    s.write_all(
        format!("GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("write");
    let (status, _, body) = read_raw_http_response(&mut s).await;
    assert_eq!(
        (status, String::from_utf8_lossy(&body).as_ref()),
        (200, "<none>")
    );
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn reverse_listener_relays_websockets_and_grpc_trailers() {
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (_proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // WebSocket through a reverse listener in front of a ws:// origin.
    let (ws_origin, ws_task) = spawn_ws_origin(false).await;
    let rl = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reverse");
    let ws_rev = rl.local_addr().expect("reverse addr");
    let target = kage_engine::ReverseTarget::parse(&format!("http://{ws_origin}")).expect("target");
    let p = Arc::clone(&proxy);
    let ws_rev_task = tokio::spawn(async move {
        let _ = p.serve_reverse(rl, target, std::future::pending()).await;
    });
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{ws_rev}/chat"))
        .await
        .expect("ws handshake through the reverse listener");
    ws.send(WsMessage::Text("hi".into())).await.expect("send");
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("reply in time")
        .expect("a message")
        .expect("ok message");
    assert_eq!(reply.to_text().unwrap(), "echo:hi");
    let _ = ws.close(None).await;

    // gRPC from an HTTP/2 TLS client to an h2c origin keeps its trailers.
    let (grpc_origin, grpc_task) = spawn_h2c_grpc_origin().await;
    let rl = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reverse");
    let grpc_rev = rl.local_addr().expect("reverse addr");
    let target =
        kage_engine::ReverseTarget::parse(&format!("http://{grpc_origin}")).expect("target");
    let p = Arc::clone(&proxy);
    let grpc_rev_task = tokio::spawn(async move {
        let _ = p.serve_reverse(rl, target, std::future::pending()).await;
    });
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();
    let mut cfg = (*tls_client_config_for_ca_pem(&ca_pem)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(grpc_rev).await.expect("connect");
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("reverse tls");
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(conn);
    let resp = h2
        .send_request(
            Request::post("https://localhost/pkg.Svc/Call")
                .header("content-type", "application/grpc")
                .body(Full::new(Bytes::from_static(b"\0\0\0\0\0")))
                .unwrap(),
        )
        .await
        .expect("grpc call");
    assert_eq!(resp.status(), 200);
    let collected = resp.into_body().collect().await.expect("body");
    assert_eq!(
        collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .map(|v| v.to_str().unwrap().to_owned())
            .as_deref(),
        Some("0"),
        "the grpc-status trailer reaches the client"
    );
    assert_eq!(collected.to_bytes().as_ref(), b"pong");

    proxy.close();
    let _ = proxy_task.await;
    let _ = ws_rev_task.await;
    let _ = grpc_rev_task.await;
    ws_task.abort();
    grpc_task.abort();
}

#[tokio::test]
async fn refused_wss_upgrade_answers_502() {
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"http/1.1"]);
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin = l.local_addr().expect("origin addr");
    let acceptor = TlsAcceptor::from(origin_tls);
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(400)
                            .body(Full::new(Bytes::from_static(b"no")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let host = format!("localhost:{}", origin.port());
    let (tunnel, head) = connect_tunnel(proxy_addr, &host).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();
    let mut tls = TlsConnector::from(tls_client_config_for_ca_pem(&ca_pem))
        .connect(ServerName::try_from("localhost").unwrap(), tunnel)
        .await
        .expect("client tls");
    tls.write_all(
        format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write upgrade");
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .expect("an answer")
        .expect("read");
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// Injects `frames` into every WebSocket relay it sees, in order, once the relay runs.
struct InjectOnStart {
    frames: Vec<kage_engine::WsInject>,
    ends: Arc<Notify>,
}

impl Addon for InjectOnStart {
    fn websocket_start(&self, flow: &Flow) {
        if let Some(ws) = flow.websocket.clone() {
            let mut frames = self.frames.clone().into_iter();
            let Some(first) = frames.next() else { return };
            // The injector is installed once the relay runs.
            std::thread::spawn(move || {
                for _ in 0..50 {
                    if ws.inject(first.clone()) {
                        for f in frames {
                            ws.inject(f);
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
        }
    }

    fn websocket_end(&self, _flow: &Flow) {
        self.ends.notify_one();
    }
}

#[tokio::test]
async fn operator_close_ends_the_relay_when_the_origin_ignores_it() {
    let (origin, origin_task) = spawn_ws_origin(true).await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let ends = Arc::new(Notify::new());
    proxy.add_addon(Arc::new(InjectOnStart {
        frames: vec![kage_engine::WsInject::Close {
            code: 1000,
            reason: String::new(),
            to: None,
        }],
        ends: Arc::clone(&ends),
    }));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let (tunnel, head) = connect_tunnel(proxy_addr, &origin.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let req = http::Request::builder()
        .uri(format!("ws://{origin}/chat"))
        .header("Host", origin.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();
    // The client keeps its socket open without answering either.
    let (_client, _) = tokio_tungstenite::client_async(req, tunnel)
        .await
        .expect("ws handshake");
    tokio::time::timeout(Duration::from_secs(3), ends.notified())
        .await
        .expect("the relay ends within the close drain");
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn operator_ping_and_close_code_reach_the_client() {
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    let (origin, origin_task) = spawn_ws_origin(false).await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let ends = Arc::new(Notify::new());
    proxy.add_addon(Arc::new(InjectOnStart {
        frames: vec![
            kage_engine::WsInject::Ping {
                to_server: false,
                payload: b"hi".to_vec(),
            },
            kage_engine::WsInject::Close {
                code: 4000,
                reason: "bye".to_owned(),
                to: None,
            },
        ],
        ends: Arc::clone(&ends),
    }));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let (tunnel, head) = connect_tunnel(proxy_addr, &origin.to_string()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let req = http::Request::builder()
        .uri(format!("ws://{origin}/chat"))
        .header("Host", origin.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();
    let (mut client, _) = tokio_tungstenite::client_async(req, tunnel)
        .await
        .expect("ws handshake");
    let mut frames = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(Ok(m)) = client.next().await {
            let close = m.is_close();
            frames.push(m);
            if close {
                break;
            }
        }
    })
    .await
    .expect("the client reads the injected frames");
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert_eq!(frames[0], WsMessage::Ping(b"hi".to_vec().into()));
    let WsMessage::Close(Some(cf)) = &frames[1] else {
        panic!("a close frame with a code: {:?}", frames[1]);
    };
    assert_eq!(
        (cf.code, cf.reason.as_str()),
        (CloseCode::from(4000), "bye")
    );
    tokio::time::timeout(Duration::from_secs(3), ends.notified())
        .await
        .expect("the relay ends after the close");
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// Needs a PKCS#11 token holding a private key and its certificate, both labelled `client`
/// (`KAGE_TEST_PKCS11_KEY` overrides): `softhsm2-util --init-token --free --label kage …`, then
/// `pkcs11-tool --write-object`. Run with `KAGE_TEST_PKCS11_MODULE=… KAGE_TEST_PKCS11_PIN=…`.
#[tokio::test]
#[ignore = "needs a PKCS#11 token (SoftHSM)"]
async fn pkcs11_key_signs_client_auth() {
    use kage_engine::{ClientCertRule, Pkcs11Spec, UpstreamTlsPolicy, load_pkcs11_key};
    let module = std::env::var("KAGE_TEST_PKCS11_MODULE").expect("KAGE_TEST_PKCS11_MODULE");
    let spec = Pkcs11Spec {
        module: module.into(),
        token: std::env::var("KAGE_TEST_PKCS11_TOKEN").unwrap_or_default(),
        key: std::env::var("KAGE_TEST_PKCS11_KEY").unwrap_or_else(|_| "client".to_owned()),
        pin: std::env::var("KAGE_TEST_PKCS11_PIN").ok(),
    };
    let key = load_pkcs11_key(&spec, None).expect("the token's key and certificate");
    let token_cert = key.cert[0].clone();
    let (port, verifier, _origin_pem, origin_task) = mtls_origin().await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let ca_pem = proxy.ca().root_cert_pem().into_bytes();
    proxy.set_upstream_tls(UpstreamTlsPolicy::new(
        false,
        Vec::new(),
        vec![ClientCertRule {
            rule: "localhost".to_owned(),
            matches: Arc::new(|t: &str| t.starts_with("localhost:")),
            key,
        }],
    ));
    assert_eq!(
        try_tunneled_get(proxy_addr, &format!("localhost:{port}"), &ca_pem)
            .await
            .as_deref(),
        Some("mtls-ok")
    );
    assert_eq!(
        verifier.seen.lock().unwrap().as_deref(),
        Some(token_cert.as_ref()),
        "the origin saw the token's certificate"
    );
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

/// A raw HTTP/2 frame: `(type, flags, stream, payload)`.
type H2Frame = (u8, u8, u32, Vec<u8>);

async fn read_h2_frame(s: &mut TcpStream) -> H2Frame {
    let mut h = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut h))
        .await
        .expect("a frame in time")
        .expect("frame header");
    let len = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await.expect("frame payload");
    let stream = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
    (h[3], h[4], stream, payload)
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let l = (payload.len() as u32).to_be_bytes();
    let mut f = vec![l[1], l[2], l[3], kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Reads frames until `stream` ends; returns its `:status` and body. Acknowledges SETTINGS.
async fn h2_response(
    s: &mut TcpStream,
    decoder: &mut loona_hpack::Decoder<'static>,
    stream: u32,
) -> (String, String) {
    let (mut status, mut body) = (String::new(), Vec::new());
    loop {
        let (kind, flags, id, payload) = read_h2_frame(s).await;
        match kind {
            0x4 if flags & 0x1 == 0 => s
                .write_all(&h2_frame(0x4, 0x1, 0, &[]))
                .await
                .expect("SETTINGS ACK"),
            0x1 if id == stream => {
                for (k, v) in decoder.decode(&payload).expect("HPACK") {
                    if k == b":status" {
                        status = String::from_utf8_lossy(&v).into_owned();
                    }
                }
            }
            0x0 if id == stream => body.extend_from_slice(&payload),
            0x7 => panic!("GOAWAY: {payload:?}"),
            _ => {}
        }
        if id == stream && matches!(kind, 0x0 | 0x1) && flags & 0x1 != 0 {
            return (status, String::from_utf8_lossy(&body).into_owned());
        }
    }
}

/// Sends `GET <target>` with `Upgrade: h2c` to `addr`, then a second request on stream 3;
/// returns both responses.
async fn h2c_upgrade_two_requests(
    addr: SocketAddr,
    target: &str,
    host: &str,
    second: Vec<(&[u8], &[u8])>,
) -> [(String, String); 2] {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    // SETTINGS_MAX_CONCURRENT_STREAMS = 100, base64url without padding.
    s.write_all(
        format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.expect("101 head");
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("upgrade: h2c"), "{head}");
    let mut preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    preface.extend_from_slice(&h2_frame(0x4, 0, 0, &[]));
    s.write_all(&preface).await.expect("preface");
    let mut decoder = loona_hpack::Decoder::new();
    let first = h2_response(&mut s, &mut decoder, 1).await;
    let block = kage_http::hpack::encode(&second);
    s.write_all(&h2_frame(0x1, 0x5, 3, &block))
        .await
        .expect("stream 3");
    let second = h2_response(&mut s, &mut decoder, 3).await;
    [first, second]
}

#[tokio::test]
async fn h2c_upgrade_answers_stream_1_and_keeps_the_connection() {
    let (origin, origin_task) = spawn_echo_origin().await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let authority = origin.to_string();
    let [first, second] = h2c_upgrade_two_requests(
        proxy_addr,
        &format!("http://{origin}/one"),
        &authority,
        vec![
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":authority", authority.as_bytes()),
            (b":path", b"/two"),
        ],
    )
    .await;
    assert_eq!(
        first,
        ("200".to_owned(), format!("host={origin} path=/one"))
    );
    assert_eq!(
        second,
        ("200".to_owned(), format!("host={origin} path=/two"))
    );
    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn reverse_listener_accepts_h2c_upgrade() {
    let (origin, origin_task) = spawn_echo_origin().await;
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (_proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let rl = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reverse");
    let raddr = rl.local_addr().expect("reverse addr");
    let target = kage_engine::ReverseTarget::parse(&format!("http://{origin}")).expect("target");
    let p = Arc::clone(&proxy);
    let reverse_task = tokio::spawn(async move {
        let _ = p.serve_reverse(rl, target, std::future::pending()).await;
    });
    let host = raddr.to_string();
    let [first, second] = h2c_upgrade_two_requests(
        raddr,
        "/one",
        &host,
        vec![
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":authority", host.as_bytes()),
            (b":path", b"/two"),
        ],
    )
    .await;
    assert_eq!(
        first,
        ("200".to_owned(), format!("host={origin} path=/one"))
    );
    assert_eq!(
        second,
        ("200".to_owned(), format!("host={origin} path=/two"))
    );
    proxy.close();
    let _ = proxy_task.await;
    let _ = reverse_task.await;
    origin_task.abort();
}

/// Counts `client_disconnected` calls.
struct DisconnectCounter {
    n: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Addon for DisconnectCounter {
    fn client_disconnected(&self, _client: &ClientConn) {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

/// Adds a [`DisconnectCounter`] to `proxy`; its count and notifier.
fn count_disconnects(proxy: &Proxy) -> (Arc<AtomicUsize>, Arc<Notify>) {
    let n = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    proxy.add_addon(Arc::new(DisconnectCounter {
        n: Arc::clone(&n),
        notify: Arc::clone(&notify),
    }));
    (n, notify)
}

/// Sends one echo over `ws`, checks the client still counts as connected, drops the socket and
/// waits for `client_disconnected`.
async fn ws_keeps_client_connected<S>(
    mut ws: tokio_tungstenite::WebSocketStream<S>,
    n: &AtomicUsize,
    notify: &Notify,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    ws.send(WsMessage::Text("hi".into())).await.expect("send");
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("reply in time")
        .expect("a message")
        .expect("ok message");
    assert_eq!(reply.to_text().unwrap(), "echo:hi");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        n.load(Ordering::SeqCst),
        0,
        "client_disconnected must not fire while the WebSocket is open"
    );
    drop(ws);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while n.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout_at(deadline, notify.notified()).await;
    }
    assert_eq!(
        n.load(Ordering::SeqCst),
        1,
        "client_disconnected fires once the WebSocket closes"
    );
}

#[tokio::test]
async fn wss_inside_mitm_holds_client_disconnect_until_ws_closes() {
    let tmp = TempDirGuard(unique_temp_dir("wss-guard"));
    let (origin_tls, _) = make_self_signed_origin_tls("localhost", &[b"http/1.1"]);
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_ln.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(origin_tls);
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() {
                        let reply = format!("echo:{}", msg.to_text().unwrap());
                        let _ = ws.send(WsMessage::Text(reply.into())).await;
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ca_root_path: Some(tmp.0.clone()),
        ssl_insecure: true,
        ..ProxyOptions::default()
    })
    .unwrap();
    let (n, notify) = count_disconnects(&proxy);
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    let authority = format!("localhost:{}", origin_addr.port());
    let (tcp, head) = connect_tunnel(proxy_addr, &authority).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let tls_cfg = tls_client_config_for_ca_pem(proxy.ca().root_cert_pem().as_bytes());
    let tls = TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("tls handshake");
    let (ws, _) = tokio_tungstenite::client_async(format!("wss://{authority}/chat"), tls)
        .await
        .expect("wss handshake inside the MITM tunnel");
    ws_keeps_client_connected(ws, &n, &notify).await;

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn reverse_ws_upgrade_holds_client_disconnect_until_ws_closes() {
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (n, notify) = count_disconnects(&proxy);
    let (_proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;
    let (ws_origin, ws_task) = spawn_ws_origin(false).await;
    let rl = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reverse");
    let ws_rev = rl.local_addr().expect("reverse addr");
    let target = kage_engine::ReverseTarget::parse(&format!("http://{ws_origin}")).expect("target");
    let p = Arc::clone(&proxy);
    let rev_task = tokio::spawn(async move {
        let _ = p.serve_reverse(rl, target, std::future::pending()).await;
    });
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ws_rev}/chat"))
        .await
        .expect("ws handshake through the reverse listener");
    ws_keeps_client_connected(ws, &n, &notify).await;

    rev_task.abort();
    proxy.close();
    let _ = proxy_task.await;
    ws_task.abort();
}

#[tokio::test]
async fn connect_wss_dials_connect_authority_and_preserves_edited_host() {
    let tmp = TempDirGuard(unique_temp_dir("wss-host-edit"));
    let (origin_tls, _) = make_self_signed_origin_tls("app.local", &[b"http/1.1"]);
    let seen_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen_hosts);
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_ln.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(origin_tls);
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acc = acceptor.clone();
            let seen_inner = Arc::clone(&seen_cb);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let cb = move |req: &WsReq, resp: WsResp| {
                    if let Some(h) = req
                        .headers()
                        .get(http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                    {
                        seen_inner.lock().unwrap().push(h.to_owned());
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tls, cb).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() {
                        let reply = format!("echo:{}", msg.to_text().unwrap());
                        let _ = ws.send(WsMessage::Text(reply.into())).await;
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });

    struct EditHostAddon;
    impl Addon for EditHostAddon {
        fn request_headers(&self, flow: &mut Flow) {
            if flow.request.method == "GET" {
                flow.request
                    .header
                    .set("Host", b"injected.internal".to_vec());
            }
        }
    }

    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ca_root_path: Some(tmp.0.clone()),
        ssl_insecure: true,
        ..ProxyOptions::default()
    })
    .unwrap();
    proxy.add_addon(Arc::new(EditHostAddon));
    let (proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // CONNECT to 127.0.0.1:<port> with SNI app.local and Host: vhost.invalid (unresolvable DNS).
    // The proxy must dial 127.0.0.1:<port> (not vhost.invalid:443) and send the addon-edited Host.
    let authority = origin_addr.to_string();
    let (tcp, head) = connect_tunnel(proxy_addr, &authority).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let tls_cfg = tls_client_config_for_ca_pem(proxy.ca().root_cert_pem().as_bytes());
    let tls = TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("app.local").unwrap(), tcp)
        .await
        .expect("tls handshake");
    let req = http::Request::builder()
        .uri("wss://vhost.invalid/ws")
        .header("Host", "vhost.invalid")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(req, tls)
        .await
        .expect("wss handshake must dial connect_authority");
    ws.send(WsMessage::Text("hi".into())).await.unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.to_text().unwrap(), "echo:hi");
    let _ = ws.close(None).await;

    assert_eq!(*seen_hosts.lock().unwrap(), vec!["injected.internal"]);

    proxy.close();
    let _ = proxy_task.await;
    origin_task.abort();
}

#[tokio::test]
async fn stopping_reverse_listener_closes_upgraded_ws_and_h2c() {
    let proxy = Proxy::new(ProxyOptions {
        addr: "127.0.0.1:0".to_owned(),
        ..ProxyOptions::default()
    })
    .expect("proxy");
    let (n, notify) = count_disconnects(&proxy);
    let (_proxy_addr, proxy_task) = start_proxy(Arc::clone(&proxy)).await;

    // 1. Reverse listener with active WebSocket session: stopping listener closes WS & disconnects.
    let (ws_origin, ws_task) = spawn_ws_origin(false).await;
    let rl_ws = TcpListener::bind("127.0.0.1:0").await.expect("bind ws rev");
    let ws_rev = rl_ws.local_addr().expect("ws rev addr");
    let target_ws =
        kage_engine::ReverseTarget::parse(&format!("http://{ws_origin}")).expect("target");
    let stop_ws = Arc::new(Notify::new());
    let stop_ws_rx = Arc::clone(&stop_ws);
    let p1 = Arc::clone(&proxy);
    let rev_ws_task = tokio::spawn(async move {
        let _ = p1
            .serve_reverse(rl_ws, target_ws, stop_ws_rx.notified())
            .await;
    });
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{ws_rev}/chat"))
        .await
        .expect("ws handshake");
    ws.send(WsMessage::Text("alive".into())).await.unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.to_text().unwrap(), "echo:alive");

    stop_ws.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(2), rev_ws_task)
        .await
        .expect("reverse ws listener stopped");
    let ws_closed = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("ws client closed on listener stop");
    assert!(matches!(ws_closed, None | Some(Err(_))));
    tokio::time::timeout(Duration::from_secs(2), async {
        while n.load(Ordering::SeqCst) < 1 {
            notify.notified().await;
        }
    })
    .await
    .expect("client_disconnected after reverse WS stop");

    // 2. Reverse listener with active h2c upgraded connection: stopping listener closes h2c.
    let (http_origin, http_task) = spawn_echo_origin().await;
    let rl_h2c = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind h2c rev");
    let h2c_rev = rl_h2c.local_addr().expect("h2c rev addr");
    let target_h2c =
        kage_engine::ReverseTarget::parse(&format!("http://{http_origin}")).expect("target");
    let stop_h2c = Arc::new(Notify::new());
    let stop_h2c_rx = Arc::clone(&stop_h2c);
    let p2 = Arc::clone(&proxy);
    let rev_h2c_task = tokio::spawn(async move {
        let _ = p2
            .serve_reverse(rl_h2c, target_h2c, stop_h2c_rx.notified())
            .await;
    });
    let mut s = TcpStream::connect(h2c_rev).await.expect("connect h2c rev");
    s.write_all(
        format!(
            "GET /one HTTP/1.1\r\n\
             Host: {h2c_rev}\r\n\
             Connection: Upgrade, HTTP2-Settings\r\n\
             Upgrade: h2c\r\n\
             HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\
             \r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    s.write_all(&h2_frame(0x4, 0, 0, &[])).await.unwrap();
    let mut decoder = loona_hpack::Decoder::new();
    let (status1, body1) = h2_response(&mut s, &mut decoder, 1).await;
    assert_eq!(status1, "200");
    assert_eq!(body1, format!("host={http_origin} path=/one"));

    stop_h2c.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(2), rev_h2c_task)
        .await
        .expect("reverse h2c listener stopped");
    let h2c_closed = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = [0u8; 256];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("h2c connection closed on listener stop");
    assert!(h2c_closed);

    proxy.close();
    let _ = proxy_task.await;
    ws_task.abort();
    http_task.abort();
}
