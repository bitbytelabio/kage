//! Integration, security, and legacy SQLite index tests for `kage-proxy`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use futures_util::future::BoxFuture;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kage_engine::Headers;
use kage_proxy::{
    ArchiveExchange, ArchiveSnapshot, BodySide, BoxConn, CancellationToken,
    DEFAULT_MAX_REPLAY_BODY, DEFAULT_MAX_REPLAY_RESPONSE, DbError, DialError, DialFn,
    ExternalExchange, HarExportOptions, HarImportOptions, HookDef, InterceptConfig, InterceptEdit,
    InterceptError, InterceptItem, InterceptPhase, InvalidReplay, PaceGuard, Pacer, PageQuery,
    REPLAY_NONCE_HEADER, RawExchange, RawTcpCapture, RawTcpFilter, RawUdpCapture, RawUdpFilter,
    ReplayError, ReplayHeader, ReplayHttp, ReplayLimits, ReplayMode, ReplayRequest, SiteMapQuery,
    SnippetFormat, Socks5Config, Socks5UdpError, SpecImportOptions, SqlitePool, TagsOrHosts,
    TcpReverseConfig, Traffic, TrafficOptions, TransparentTcpConfig, TransparentTcpError,
    Udp4ResolverFn, WsPageQuery, build_socks5_udp_packet, compile_hooks, decode_body, dry_run_hook,
    index_body, is_self_redirect, parse_original_dst_ipv4, parse_socks5_udp_header,
    validate_hook_def, validate_proxy_url,
};
use kage_rewrite::{
    ACTION_SET_HEADER, Action, Header as RwHeader, Input as RwInput, Matchers, Options,
    PHASE_REQUEST, Request as RwRequest, Response as RwResponse, RewriteRule, Set,
};
use rusqlite::{Connection, ErrorCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

// Valid RFC 7932 uncompressed brotli stream decoding to "compressed-brotli-needle-000".
const BROTLI_SAMPLE: &[u8] = &[
    176, 1, 16, b'c', b'o', b'm', b'p', b'r', b'e', b's', b's', b'e', b'd', b'-', b'b', b'r', b'o',
    b't', b'l', b'i', b'-', b'n', b'e', b'e', b'd', b'l', b'e', b'-', b'0', b'0', b'0', 3,
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "kage-proxy-test-{prefix}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dst_p = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_p);
        } else {
            fs::copy(entry.path(), &dst_p).expect("copy fixture file");
        }
    }
}

async fn open_live_traffic(dir: &Path) -> (Arc<Traffic>, tokio::task::JoinHandle<()>) {
    open_live_traffic_with(dir, None).await
}

async fn open_live_traffic_with(
    dir: &Path,
    pacer: Option<Arc<dyn Pacer>>,
) -> (Arc<Traffic>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy local addr");
    let mut opts = TrafficOptions::new(addr.to_string());
    if let Some(pacer) = pacer {
        opts.pacer = pacer;
    }
    let tr = Traffic::open(dir, opts).expect("open traffic");
    let tr_bg = Arc::clone(&tr);
    let task = tokio::spawn(async move {
        let _ = tr_bg.serve_listener(listener).await;
    });
    (tr, task)
}

/// A client sending every request through `proxy` and trusting the recording proxy's CA.
fn client_via(tr: &Traffic, proxy: &str) -> reqwest::Client {
    let ca_pem = fs::read(tr.ca_cert_path()).expect("read ca pem");
    reqwest::Client::builder()
        .timeout(TEST_TIMEOUT)
        .proxy(reqwest::Proxy::all(proxy).expect("proxy url"))
        .tls_certs_merge([reqwest::Certificate::from_pem(&ca_pem).expect("parse ca pem")])
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build client")
}

fn proxy_client(tr: &Traffic) -> reqwest::Client {
    client_via(tr, &tr.proxy_addr())
}

fn make_localhost_tls() -> Arc<rustls::ServerConfig> {
    make_localhost_tls_with_cert().0
}

fn make_localhost_tls_with_cert() -> (
    Arc<rustls::ServerConfig>,
    rustls_pki_types::CertificateDer<'static>,
) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate localhost cert");
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .expect("server cert");
    (Arc::new(cfg), cert.der().clone())
}

fn build_resp(ct: &str, enc: Option<&str>, body: Bytes) -> Response<Full<Bytes>> {
    let mut b = Response::builder().status(200).header("Content-Type", ct);
    if let Some(e) = enc {
        b = b.header("Content-Encoding", e);
    }
    b.body(Full::new(body)).expect("build test response")
}

// ---------------------------------------------------------------- 1. SQLite Cross-Compat

#[test]
fn fingerprint_store_gains_quic_columns() {
    let tmp = TempDir::new("fp-quic-columns");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    tr.close().expect("close");
    drop(tr);
    // A store from before HTTP/3: the fingerprint table without the QUIC columns.
    let db = Connection::open(tmp.path().join("_index/index.sqlite")).expect("sqlite");
    db.execute_batch(
        "DROP TABLE client_fingerprints;
         CREATE TABLE client_fingerprints (
           id TEXT PRIMARY KEY, ja4 TEXT NOT NULL, akamai TEXT NOT NULL DEFAULT '',
           raw_hello BLOB NOT NULL, h2_spec TEXT NOT NULL DEFAULT '', first_ts INTEGER NOT NULL);",
    )
    .expect("legacy table");
    drop(db);
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("reopen");
    let cols: Vec<String> = tr
        .db()
        .with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT name FROM pragma_table_info('client_fingerprints')")?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(r.get::<_, String>(0)?);
            }
            Ok(out)
        })
        .expect("table_info");
    for col in ["quic_hello", "quic_ja4", "quic_spec"] {
        assert!(
            cols.iter().any(|c| c == col),
            "missing column {col}: {cols:?}"
        );
    }
    assert_eq!(
        tr.exchange_fingerprint_summary("nope").expect("summary"),
        None
    );
    tr.close().expect("close");
}

#[test]
fn reopening_an_old_index_backfills_url_templates() {
    let tmp = TempDir::new("tmpl-backfill");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let id = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://h.test/api/v1/organization-memberships".into(),
            ..RawExchange::default()
        })
        .expect("record");
    tr.close().expect("close");
    drop(tr);
    // An index written by a version that folded word routes into `{token}`.
    let db = Connection::open(tmp.path().join("_index/index.sqlite")).expect("sqlite");
    db.execute_batch("UPDATE exchanges SET url_template='/api/v1/{token}'; PRAGMA user_version=0;")
        .expect("old templates");
    drop(db);
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("reopen");
    assert_eq!(
        tr.meta(&id).expect("meta").url_template,
        "/api/v1/organization-memberships"
    );
    tr.close().expect("close");
}

#[test]
fn shift_jis_body_is_searched_and_read_as_text() {
    let tmp = TempDir::new("sjis-body");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let sjis = kage_charset::Encoding::for_label(b"shift_jis")
        .expect("shift_jis")
        .encode("<p>検索テスト</p>")
        .0
        .into_owned();
    let id = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://jp.test/sjis".into(),
            status: 200,
            response_headers: vec![("Content-Type".into(), "text/html; charset=Shift_JIS".into())],
            response_body: sjis,
            ..RawExchange::default()
        })
        .expect("record");
    let (rows, total) = tr
        .page(
            &PageQuery {
                body: "検索テスト".into(),
                ..PageQuery::default()
            },
            0,
            10,
        )
        .expect("page");
    assert_eq!(total, 1);
    assert_eq!(rows[0].id, id);
    let body = tr
        .read_body(&id, BodySide::Resp, true, 0, 0)
        .expect("read body");
    assert!(body.text().contains("検索テスト"), "{}", body.text());
    tr.close().expect("close");
}

#[test]
fn sqlite_opens_legacy_index_and_reads_all_tables() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artex_index");
    assert!(
        fixture.join("_index/index.sqlite").exists(),
        "legacy index fixture missing"
    );

    let tmp = TempDir::new("sqlite-compat");
    copy_dir_recursive(&fixture, tmp.path());

    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open legacy index");

    // Exchanges count, page, search, hosts
    assert_eq!(tr.count().expect("count"), 2);
    let hosts = tr.hosts().expect("hosts");
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].host, "artex-compat.example");
    assert_eq!(hosts[0].count, 2);

    let (rows, total) = tr
        .page(
            &PageQuery {
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            0,
            10,
        )
        .expect("page");
    assert_eq!(total, 2);
    assert_eq!(rows.len(), 2);

    let inline_row = rows
        .iter()
        .find(|r| r.url.contains("/api/v1/users/42"))
        .expect("inline legacy exchange");
    let big_row = rows
        .iter()
        .find(|r| r.url.contains("/static/big.txt"))
        .expect("spilled legacy exchange");

    // Read inline exchange + metadata
    let meta = tr.meta(&inline_row.id).expect("meta");
    assert_eq!(meta.method, "POST");
    assert_eq!(meta.url_template, "/api/v1/users/{id}");
    assert_eq!(meta.status, 200);
    // Provenance columns are added to a legacy index and default to proxied traffic.
    assert_eq!(meta.origin, "proxy");
    assert_eq!(meta.tag, "");
    assert_eq!(meta.parent_id, "");
    let cols: Vec<String> = tr
        .db()
        .with_conn(|c| {
            let mut stmt = c.prepare("SELECT name FROM pragma_table_info('exchanges')")?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(r.get::<_, String>(0)?);
            }
            Ok(out)
        })
        .expect("table_info");
    for col in ["origin", "tag", "parent_id", "fp_id"] {
        assert!(cols.iter().any(|c| c == col), "missing column {col}");
    }
    let fp_tables: i64 = tr
        .db()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='client_fingerprints'",
            [],
            |r| r.get(0),
        )
        .expect("fingerprint table");
    assert_eq!(fp_tables, 1);
    let (req_txt, resp_txt) = tr.get(&inline_row.id).expect("get inline");
    assert!(req_txt.contains("artex-go"));
    assert!(resp_txt.contains("go-sqlite-trigram-needle-xyz"));
    assert!(resp_txt.contains("跨境测试数据"));

    // Read legacy spilled 256 KiB+ blob
    let (_, big_resp) = tr.get(&big_row.id).expect("get spilled");
    let marker = "@blob sha256:";
    let idx = big_resp.find(marker).expect("spilled blob ref");
    let hash = &big_resp[idx + marker.len()..idx + marker.len() + 64];
    let (prefix, full_len) = tr.blob_range(hash, 0, 24).expect("blob_range");
    assert_eq!(prefix, b"ARTEX-GO-SPILLED-HEADER:");
    assert!(full_len > 256 * 1024);

    // FTS5 trigram search over the legacy ex_fts (ASCII + CJK)
    let hit_ascii = tr
        .response_containing(&["trigram-needle-xyz".to_owned()], 0, i64::MAX)
        .expect("fts ascii");
    assert!(hit_ascii.is_some(), "expected ASCII trigram match");
    let hit_cjk = tr
        .response_containing(&["跨境测试".to_owned()], 0, i64::MAX)
        .expect("fts cjk");
    assert!(hit_cjk.is_some(), "expected CJK trigram match");

    // Stream messages in the legacy schema
    let (s_cnt, _) = tr.stream_info(&inline_row.id).expect("stream_info");
    assert_eq!(s_cnt, 1);
    let (sm_items, sm_total) = tr
        .stream_messages(&inline_row.id, 0, 10)
        .expect("stream_messages");
    assert_eq!(sm_total, 1);
    assert_eq!(sm_items[0].event, "update");
    assert_eq!(sm_items[0].event_id, "ev-1");
    assert_eq!(sm_items[0].payload, "stream-data");

    // Rewrite trace (source_kind='hook', hook_version=2) in the legacy schema
    let (rw_flag, rw_rules) = tr.rewrite_info(&inline_row.id).expect("rewrite_info");
    assert!(rw_flag);
    assert!(rw_rules.is_empty()); // rule_id is NULL for hook trace row

    // Raw TCP streams in the legacy index
    let (tcps, tcp_total) = tr
        .list_raw_tcp_streams(&RawTcpFilter::default())
        .expect("list_raw_tcp_streams");
    assert_eq!(tcp_total, 1);
    assert_eq!(tcps[0].host, "tcp-compat.example");
    assert_eq!(tcps[0].port, 9001);
    assert_eq!(tcps[0].c2s_preview, b"hello-go-tcp-req");
    assert_eq!(tcps[0].s2c_preview, b"hello-go-tcp-resp");
    let got_tcp = tr
        .get_raw_tcp_stream(&tcps[0].id)
        .expect("get_raw_tcp_stream")
        .expect("tcp row");
    assert_eq!(got_tcp.id, tcps[0].id);

    // Raw UDP datagrams in the legacy index
    let (udps, udp_total) = tr
        .list_raw_udp_datagrams(&RawUdpFilter::default())
        .expect("list_raw_udp_datagrams");
    assert_eq!(udp_total, 1);
    assert_eq!(udps[0].host, "udp-compat.example");
    assert_eq!(udps[0].port, 5353);
    assert_eq!(udps[0].association_id, "assoc-go-1");
    assert_eq!(udps[0].preview, b"hello-go-udp-dgram");

    // Write a new exchange from Rust into the legacy DB, close, and verify integrity_check
    tr.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://rust-added.example/ping".to_owned(),
        status: 201,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
        response_body: "rust-roundtrip-needle-777".to_owned(),
    })
    .expect("record_external into legacy DB");
    assert_eq!(tr.count().expect("count after insert"), 3);
    tr.close().expect("close");

    let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("integrity_check");
    assert_eq!(integrity, "ok");
    let (sk, hid, hver): (String, i64, i64) = conn
        .query_row(
            "SELECT source_kind, hook_id, hook_version FROM exchange_rewrites WHERE exchange_id = ?1",
            [&inline_row.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("read legacy exchange_rewrites hook row");
    assert_eq!(sk, "hook");
    assert_eq!(hid, 99);
    assert_eq!(hver, 2);
}

// ---------------------------------------------------------------- 2. Compression & Decoding

#[test]
fn encoding_gzip_multistream_deflate_zlib_raw_brotli_and_limits() {
    // Multi-member gzip stream
    let mut gz = Vec::new();
    {
        let mut e1 = GzEncoder::new(&mut gz, Compression::default());
        e1.write_all(b"part-one-").expect("gz1");
        e1.finish().expect("gz1 finish");
        let mut e2 = GzEncoder::new(&mut gz, Compression::default());
        e2.write_all(b"part-two").expect("gz2");
        e2.finish().expect("gz2 finish");
    }
    let mut h = Headers::new();
    h.set("Content-Encoding", "gzip");
    assert_eq!(
        decode_body(&h, &gz, 1024).as_deref(),
        Some(b"part-one-part-two".as_slice())
    );

    // x-gzip alias
    h.set("Content-Encoding", "X-GZIP");
    assert_eq!(
        decode_body(&h, &gz, 1024).as_deref(),
        Some(b"part-one-part-two".as_slice())
    );

    // Truncated/corrupt gzip preserves partial decoded bytes
    let mut big_gz = Vec::new();
    {
        let mut e = GzEncoder::new(&mut big_gz, Compression::default());
        e.write_all(&b"prefix-data-".repeat(2000)).expect("big gz");
        e.finish().expect("big gz finish");
    }
    big_gz.truncate(big_gz.len() / 2);
    h.set("Content-Encoding", "gzip");
    let partial = decode_body(&h, &big_gz, 1024 * 1024).expect("partial gzip decoded");
    assert!(partial.starts_with(b"prefix-data-"));

    // Invalid gzip magic -> None
    assert!(decode_body(&h, b"not-a-gzip-stream", 1024).is_none());

    // Deflate: zlib wrapper
    let mut zbuf = Vec::new();
    {
        let mut e = ZlibEncoder::new(&mut zbuf, Compression::default());
        e.write_all(b"zlib-payload").expect("zlib");
        e.finish().expect("zlib finish");
    }
    h.set("Content-Encoding", "deflate");
    assert_eq!(
        decode_body(&h, &zbuf, 1024).as_deref(),
        Some(b"zlib-payload".as_slice())
    );

    // Deflate: raw RFC 1951 fallback
    let mut rbuf = Vec::new();
    {
        let mut e = DeflateEncoder::new(&mut rbuf, Compression::default());
        e.write_all(b"raw-flate-payload").expect("raw");
        e.finish().expect("raw finish");
    }
    assert_eq!(
        decode_body(&h, &rbuf, 1024).as_deref(),
        Some(b"raw-flate-payload".as_slice())
    );

    // Brotli
    h.set("Content-Encoding", "br");
    assert_eq!(
        decode_body(&h, BROTLI_SAMPLE, 1024).as_deref(),
        Some(b"compressed-brotli-needle-000".as_slice())
    );

    // Bounded limit cap
    assert_eq!(
        decode_body(&h, BROTLI_SAMPLE, 10).as_deref(),
        Some(b"compressed".as_slice())
    );

    // Stacked layers are undone outermost-first: br over a gzip stream fails.
    h.set("Content-Encoding", "gzip, br");
    assert!(decode_body(&h, &gz, 1024).is_none());

    // Identity ignored
    h.set("Content-Encoding", "identity");
    assert!(decode_body(&h, b"plain", 1024).is_none());

    // index_body skips binary Content-Type and NUL bytes
    h.set("Content-Encoding", "gzip");
    h.set("Content-Type", "image/png");
    assert!(index_body(&h, &gz).is_none());

    let mut nul_gz = Vec::new();
    {
        let mut e = GzEncoder::new(&mut nul_gz, Compression::default());
        e.write_all(b"abc\0def").expect("nul gz");
        e.finish().expect("nul gz finish");
    }
    h.set("Content-Type", "text/plain");
    // Decoded body with NUL byte returns Some("") (overrides spill's index text to empty).
    assert_eq!(index_body(&h, &nul_gz).as_deref(), Some(""));
    assert_eq!(index_body(&h, &gz).as_deref(), Some("part-one-part-two"));
}

// ---------------------------------------------------------------- 3. Store, FTS Resume, Perms, Stage, Recovery & Compact

#[test]
fn store_fts_resume_perms_staging_recovery_and_compact() {
    let tmp = TempDir::new("store-lifecycle");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open traffic");

    // Verify CA key permission 0600 on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ca_key = tmp.path().join("_ca").join(kage_engine::CA_KEY_FILE);
        let mode = fs::metadata(&ca_key)
            .expect("ca key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "CA key must be 0600");
    }

    // Spill > 256 KiB blob and verify 0700/0600 perms
    let big = "S".repeat(260 * 1024);
    tr.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://host-a.test/blob".to_owned(),
        status: 200,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
        response_body: big,
    })
    .expect("record big");

    tr.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://host-b.test/keep".to_owned(),
        status: 200,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
        response_body: "keep-me-needle".to_owned(),
    })
    .expect("record keep");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let blobs_dir = tmp.path().join("_blobs");
        let dir_mode = fs::metadata(&blobs_dir)
            .expect("blobs dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "_blobs dir must be 0700");
        let mut found_blob = false;
        for shard in fs::read_dir(blobs_dir.join("sha256")).expect("read sha256") {
            let shard = shard.expect("shard");
            for f in fs::read_dir(shard.path()).expect("read shard") {
                let f = f.expect("blob file");
                let fmode = fs::metadata(f.path())
                    .expect("blob meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(fmode, 0o600, "spilled blob file must be 0600");
                found_blob = true;
            }
        }
        assert!(found_blob, "expected spilled blob file");
    }

    // Read evidence rejects path traversal in legacy fallback without touching filesystem
    for bad in ["../etc/passwd", "/etc/passwd", "sub/dir"] {
        let mut yielded = 0usize;
        let res = tr.read_evidence(&[bad.to_owned()], |_| {
            yielded += 1;
            Ok(())
        });
        assert!(res.is_err(), "traversal id {bad} must error");
        assert_eq!(yielded, 0, "traversal id {bad} must not yield evidence");
    }

    // Staged host delete holds an uncommitted WAL tx: stage.deleted()==1, readers still see 2 until commit
    let mut stage = tr
        .stage_delete_hosts_exact(&["host-a.test".to_owned()])
        .expect("stage delete");
    assert_eq!(stage.deleted(), 1);
    assert_eq!(tr.count().expect("count while staged"), 2);
    stage.rollback().expect("rollback stage");
    assert_eq!(tr.count().expect("count after rollback"), 2);

    let mut stage2 = tr
        .stage_delete_hosts_exact(&["host-a.test".to_owned()])
        .expect("stage delete 2");
    assert_eq!(stage2.deleted(), 1);
    stage2.commit().expect("commit stage 2");
    assert_eq!(tr.count().expect("count after commit"), 1);

    // Close, simulate an unindexed ex_fts_pending row, reopen, and verify FTS worker resumes
    tr.close().expect("close before fts resume");
    {
        let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
        conn.execute(
            "INSERT INTO exchanges(id, ts, host, method, url_template, url, status, content_type, req_len, resp_len) \
             VALUES ('pending-ex-1', 1735689600, 'resume.test', 'GET', '/r', 'https://resume.test/r', 200, 'text/plain', 0, 26)",
            [],
        )
        .expect("insert pending exchange");
        let rowid: i64 = conn
            .query_row(
                "SELECT rowid FROM exchanges WHERE id='pending-ex-1'",
                [],
                |r| r.get(0),
            )
            .expect("rowid");
        conn.execute(
            "INSERT INTO exchange_bodies(id, req_head, req_body, req_blob, resp_head, resp_body, resp_blob) \
             VALUES ('pending-ex-1', 'GET /r HTTP/1.1\n', X'', '', 'HTTP 200\n', ?, '')",
            [b"resumed-fts-pending-needle".as_slice()],
        )
        .expect("insert pending body");
        conn.execute(
            "INSERT INTO ex_fts_pending(rowid, id, content) VALUES (?1, 'pending-ex-1', ?2)",
            rusqlite::params![rowid, "resumed-fts-pending-needle"],
        )
        .expect("insert pending fts");
    }

    let tr2 =
        Traffic::open(tmp.path(), TrafficOptions::new("")).expect("reopen traffic for FTS resume");
    let hit = tr2
        .response_containing(&["resumed-fts-pending-needle".to_owned()], 0, i64::MAX)
        .expect("response_containing after resume");
    assert!(
        hit.is_some(),
        "FTS worker should resume and index ex_fts_pending"
    );

    // Delete all (compacts index) + verify PRAGMA auto_vacuum == 2 and freelist_count == 0
    tr2.delete_all().expect("delete_all");
    assert_eq!(tr2.count().expect("count after delete_all"), 0);
    tr2.close().expect("close tr2");

    let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
    let auto_vac: i32 = conn
        .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
        .expect("auto_vacuum");
    let freelist: i32 = conn
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .expect("freelist_count");
    assert_eq!(auto_vac, 2);
    assert_eq!(freelist, 0);
}

// ---------------------------------------------------------------- 4. Tamper Hooks (Fail-Open + Taint Masking)

#[test]
fn tamper_hooks_fail_open_and_taint_masking() {
    let good_def = HookDef {
        id: 10,
        name: "add-tag".to_owned(),
        enabled: true,
        phase: PHASE_REQUEST.to_owned(),
        priority: 1,
        matchers: Matchers::default(),
        source: r#"fn on_request(req) {
            req.set_header("X-Hook", "applied-val");
            req.set_header("Authorization", "Bearer top-secret-token");
        }"#
        .to_owned(),
        source_sha256: String::new(),
        version: 1,
        note: String::new(),
        tag_prefix: String::new(),
        skip_tags: Vec::new(),
    };
    validate_hook_def(&good_def).expect("valid hook def");

    // Step-limit exceeding hook mutates header first then loops forever -> MAP.md:72 skips write-back
    let bad_def = HookDef {
        id: 11,
        name: "loop-fail".to_owned(),
        enabled: true,
        phase: PHASE_REQUEST.to_owned(),
        priority: 2,
        matchers: Matchers::default(),
        source: r#"fn on_request(req) {
            req.set_header("X-Leaked", "should-never-commit");
            let i = 0;
            while i < 1000000 {
                i += 1;
            }
        }"#
        .to_owned(),
        source_sha256: String::new(),
        version: 1,
        note: String::new(),
        tag_prefix: String::new(),
        skip_tags: Vec::new(),
    };

    let (hs, load_errs) = compile_hooks(&[good_def.clone(), bad_def], b"trace-hmac-key");
    assert!(load_errs.is_empty());

    let tainted = BTreeSet::from(["header:Authorization".to_owned()]);
    let input = RwInput {
        request: RwRequest {
            method: "GET".to_owned(),
            url: "https://hook.test/api".parse().expect("url"),
            header: RwHeader::new(),
            body: Vec::new(),
        },
        response: RwResponse::default(),
        stream: false,
        is_binary: None,
        in_scope: None,
    };

    let res = hs.apply(PHASE_REQUEST, input, Some(&tainted));
    assert!(res.changed);
    assert_eq!(
        res.request
            .header
            .get("X-Hook")
            .and_then(|v| v.first())
            .map(Vec::as_slice),
        Some(b"applied-val".as_slice())
    );
    // Failed hook 11 must NOT have committed X-Leaked!
    assert!(
        !res.request.header.contains_key("X-Leaked"),
        "MAP.md:72: failed hook must skip write-back"
    );
    assert!(hs.last_error(11).is_some());

    // Tainted Authorization header must be masked in trace lines (raw secret absent, HMAC hash present)
    let auth_line = res
        .lines
        .iter()
        .find(|l| l.field == "header:Authorization")
        .expect("Authorization trace line");
    assert!(
        auth_line.after.is_empty(),
        "tainted header value must not appear in trace after"
    );
    assert!(
        !auth_line.after_hash.is_empty(),
        "tainted header must carry HMAC after_hash"
    );

    // dry_run_hook works standalone
    let dry = dry_run_hook(
        &good_def,
        RwInput {
            request: RwRequest {
                method: "GET".to_owned(),
                url: "https://hook.test/dry".parse().expect("url"),
                header: RwHeader::new(),
                body: Vec::new(),
            },
            response: RwResponse::default(),
            stream: false,
            is_binary: None,
            in_scope: None,
        },
        b"k",
    )
    .expect("dry_run_hook");
    assert!(dry.changed);
}

// ---------------------------------------------------------------- 5. Replay Validation & Single-Use Nonce

#[tokio::test]
async fn replay_validation_and_single_use_nonce() {
    let tmp = TempDir::new("replay-nonce");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;

    // Validation rejections
    let err_scheme = tr
        .replay(
            ReplayRequest {
                method: "GET".to_owned(),
                url: "ftp://example.com/file".to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
                apply_rules: false,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("ftp rejected");
    assert!(matches!(
        err_scheme,
        ReplayError::Invalid(InvalidReplay::NotHttp)
    ));

    let err_userinfo = tr
        .replay(
            ReplayRequest {
                method: "GET".to_owned(),
                url: "http://user:pass@example.com/".to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
                apply_rules: false,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("userinfo rejected");
    assert!(matches!(
        err_userinfo,
        ReplayError::Invalid(InvalidReplay::UserInfo)
    ));

    let err_big = tr
        .replay(
            ReplayRequest {
                method: "POST".to_owned(),
                url: "http://example.com/".to_owned(),
                headers: Vec::new(),
                body: vec![0u8; DEFAULT_MAX_REPLAY_BODY + 1],
                apply_rules: false,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("oversized body rejected");
    assert!(matches!(err_big, ReplayError::BodyTooLarge { .. }));

    // Live echo origin returning X-Rewritten and X-Kage-Replay-Nonce presence
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_ln.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|req: Request<Incoming>| async move {
                            let rw = req
                                .headers()
                                .get("x-rewritten")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none")
                                .to_owned();
                            let nonce = req.headers().get(REPLAY_NONCE_HEADER).is_some();
                            Ok::<_, std::convert::Infallible>(build_resp(
                                "text/plain",
                                None,
                                Bytes::from(format!("rw={rw};nonce={nonce}")),
                            ))
                        }),
                    )
                    .await;
            });
        }
    });

    // Install rewrite rule setting X-Rewritten: from-rule
    let set = Set::compile(
        &[RewriteRule {
            id: 42,
            name: "set-rw".to_owned(),
            enabled: true,
            phase: PHASE_REQUEST.to_owned(),
            priority: 1,
            matchers: Matchers::default(),
            actions: Some(vec![Action {
                typ: ACTION_SET_HEADER.to_owned(),
                name: "X-Rewritten".to_owned(),
                regex: String::new(),
                value: "from-rule".to_owned(),
                literal: false,
                sensitive: false,
            }]),
            note: String::new(),
        }],
        Options::default(),
    );
    tr.set_rewrite_rules(Some(Arc::new(set)));

    // 1) Replay with apply_rules=false mints a single-use nonce, bypasses rewrite, and strips nonce upstream
    let r_bypass = timeout(
        TEST_TIMEOUT,
        tr.replay(
            ReplayRequest {
                method: "GET".to_owned(),
                url: format!("http://{origin_addr}/bypass"),
                headers: vec![ReplayHeader {
                    name: "X-Custom".to_owned(),
                    value: "1".to_owned(),
                }],
                body: Vec::new(),
                apply_rules: false,
                ..Default::default()
            },
            None,
        ),
    )
    .await
    .expect("replay timeout")
    .expect("replay bypass ok");
    assert!(r_bypass.raw.contains("rw=none;nonce=false"));

    // 2) External client sending a spoofed X-Kage-Replay-Nonce must have it stripped AND rules still run!
    let cli = proxy_client(&tr);
    let spoof_req = cli
        .get(format!("http://{origin_addr}/spoof"))
        .header(REPLAY_NONCE_HEADER, "deadbeef-forged")
        .send();
    let spoof_resp = timeout(TEST_TIMEOUT, spoof_req)
        .await
        .expect("spoof timeout")
        .expect("spoof resp");
    let spoof_body = spoof_resp.bytes().await.expect("spoof body");
    assert_eq!(&spoof_body[..], b"rw=from-rule;nonce=false");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// `n` bytes of the `(i % 251)` pattern the bulk origin serves.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// An HTTP/1 origin: `GET /three|/five|/six` → 3, 5 or 6 MiB of [`pattern`];
/// `POST /up` → reads the body, answers `ok`; `GET /slow` → `slow` after 200 ms.
async fn spawn_bulk_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body_util::BodyExt;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = ln.local_addr().expect("origin addr");
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|req: Request<Incoming>| async move {
                            let mib = |n: usize| {
                                build_resp(
                                    "application/octet-stream",
                                    None,
                                    Bytes::from(pattern(n << 20)),
                                )
                            };
                            let resp = match req.uri().path() {
                                "/three" => mib(3),
                                "/five" => mib(5),
                                "/six" => mib(6),
                                "/up" => {
                                    let _ = req.into_body().collect().await;
                                    build_resp("text/plain", None, Bytes::from_static(b"ok"))
                                }
                                "/slow" => {
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    build_resp("text/plain", None, Bytes::from_static(b"slow"))
                                }
                                _ => {
                                    let mut r = build_resp("text/plain", None, Bytes::new());
                                    *r.status_mut() = http::StatusCode::NOT_FOUND;
                                    r
                                }
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }),
                    )
                    .await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn repeater_limits_follow_settings() {
    let dir = TempDir::new("replay-limits");
    let (tr, proxy_task) = open_live_traffic(dir.path()).await;
    let (origin, origin_task) = spawn_bulk_origin().await;
    let get = || ReplayRequest {
        method: "GET".to_owned(),
        url: format!("http://{origin}/three"),
        apply_rules: false,
        ..Default::default()
    };
    let full = timeout(TEST_TIMEOUT, tr.replay(get(), None))
        .await
        .expect("replay timeout")
        .expect("replay ok");
    assert!(!full.truncated, "3 MiB fits the 32 MiB default");
    assert_eq!(full.body, pattern(3 << 20));

    tr.set_replay_limits(ReplayLimits {
        body: DEFAULT_MAX_REPLAY_BODY,
        response: 1 << 20,
    });
    let cut = timeout(TEST_TIMEOUT, tr.replay(get(), None))
        .await
        .expect("replay timeout")
        .expect("replay ok");
    assert!(cut.truncated, "cut at the 1 MiB setting");
    assert_eq!(cut.body, pattern(1 << 20));
    // Over the proxy's stream threshold: the replay still gets its recorded exchange.
    let started = std::time::Instant::now();
    let streamed = timeout(
        TEST_TIMEOUT,
        tr.replay(
            ReplayRequest {
                url: format!("http://{origin}/six"),
                ..get()
            },
            None,
        ),
    )
    .await
    .expect("replay timeout")
    .expect("replay ok");
    assert!(
        streamed.truncated && streamed.recorded,
        "truncated={} recorded={}",
        streamed.truncated,
        streamed.recorded
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "recorded without waiting out the record timeout: {:?}",
        started.elapsed()
    );

    tr.set_replay_limits(ReplayLimits {
        body: 1 << 20,
        response: DEFAULT_MAX_REPLAY_RESPONSE,
    });
    let err = tr
        .replay(
            ReplayRequest {
                method: "POST".to_owned(),
                url: format!("http://{origin}/up"),
                body: vec![0u8; 2 << 20],
                apply_rules: false,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("over the request cap");
    assert!(
        matches!(
            err,
            ReplayError::BodyTooLarge {
                limit: 1_048_576,
                ..
            }
        ),
        "{err:?}"
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// Every row of `tr` once there are `n`, polling up to 5 s.
async fn wait_rows(tr: &Traffic, n: usize) -> Vec<kage_proxy::ExchangeMeta> {
    let q = PageQuery {
        resp_min: -1,
        resp_max: -1,
        ..PageQuery::default()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (rows, _) = tr.page(&q, 0, 10).expect("page");
        if rows.len() >= n || tokio::time::Instant::now() >= deadline {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn large_bodies_are_recorded_in_full() {
    let dir = TempDir::new("large-bodies");
    let (tr, proxy_task) = open_live_traffic(dir.path()).await;
    let (origin, origin_task) = spawn_bulk_origin().await;
    let cli = proxy_client(&tr);
    for (path, mib) in [("five", 5usize), ("six", 6)] {
        let body = timeout(TEST_TIMEOUT, async {
            cli.get(format!("http://{origin}/{path}"))
                .send()
                .await?
                .bytes()
                .await
        })
        .await
        .expect("download timeout")
        .expect("download");
        assert_eq!(
            &body[..],
            &pattern(mib << 20)[..],
            "/{path} through the proxy"
        );
    }
    let upload = pattern((5 << 20) + 128);
    let ok = timeout(TEST_TIMEOUT, async {
        cli.post(format!("http://{origin}/up"))
            .body(upload.clone())
            .send()
            .await?
            .bytes()
            .await
    })
    .await
    .expect("upload timeout")
    .expect("upload");
    assert_eq!(&ok[..], b"ok");

    let rows = wait_rows(&tr, 3).await;
    assert_eq!(rows.len(), 3, "every exchange is recorded: {rows:?}");
    for (path, mib) in [("/five", 5usize), ("/six", 6)] {
        let row = rows
            .iter()
            .find(|r| r.url.ends_with(path))
            .unwrap_or_else(|| panic!("{path} recorded"));
        let len = mib << 20;
        assert_eq!(row.resp_len, len as i64, "{path} length");
        let b = tr
            .read_body(&row.id, BodySide::Resp, false, 0, 0)
            .expect("read the response body");
        assert_eq!(b.total, len as u64, "{path} stored size");
        assert!(b.data == pattern(len), "{path} body stored exactly");
    }
    let up = rows
        .iter()
        .find(|r| r.url.ends_with("/up"))
        .expect("/up recorded");
    let b = tr
        .read_body(&up.id, BodySide::Req, false, 0, 0)
        .expect("read the request body");
    assert!(
        b.data == upload,
        "upload stored exactly ({} bytes)",
        b.data.len()
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn large_response_cut_short_is_recorded_with_note() {
    const SENT: usize = (11 << 20) / 2;
    let dir = TempDir::new("large-cut");
    let (tr, proxy_task) = open_live_traffic(dir.path()).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin = ln.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 6291456\r\n\r\n",
                    )
                    .await;
                let _ = s.write_all(&pattern(SENT)).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let mut ev = tr.subscribe();
    let cli = proxy_client(&tr);
    let got = timeout(TEST_TIMEOUT, async {
        cli.get(format!("http://{origin}/cut"))
            .send()
            .await?
            .bytes()
            .await
    })
    .await
    .expect("download timeout");
    assert!(got.is_err(), "the client sees the transfer fail");

    let e = timeout(Duration::from_secs(5), ev.recv())
        .await
        .expect("an exchange event within 5 s")
        .expect("event");
    assert_eq!(e.resp_len, SENT as i64);
    assert!(
        e.note.contains("response body incomplete"),
        "note: {:?}",
        e.note
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn har_export_has_measured_timings() {
    let dir = TempDir::new("har-timings");
    let (tr, proxy_task) = open_live_traffic(dir.path()).await;
    let (origin, origin_task) = spawn_bulk_origin().await;
    let cli = proxy_client(&tr);
    let body = timeout(TEST_TIMEOUT, async {
        cli.get(format!("http://{origin}/slow"))
            .send()
            .await?
            .bytes()
            .await
    })
    .await
    .expect("timeout")
    .expect("fetch /slow");
    assert_eq!(&body[..], b"slow");
    assert_eq!(wait_rows(&tr, 1).await.len(), 1);

    let (har, _) = tr
        .export_har(
            &PageQuery {
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            HarExportOptions::default(),
        )
        .expect("export");
    let entries = har.log.and_then(|l| l.entries).expect("entries");
    let e = &entries[0];
    let t = &e.timings;
    assert!(t.wait >= 200.0, "wait covers the origin's 200 ms: {t:?}");
    assert!(t.blocked >= 0.0 && t.receive >= 0.0, "{t:?}");
    assert_eq!(t.dns, -1.0);
    assert!(
        (e.time - (t.blocked + t.send + t.wait + t.receive)).abs() < 1e-6,
        "time {} is the sum of {t:?}",
        e.time
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

// ---------------------------------------------------------------- 6. Live Proxy MITM (HTTPS + Compression + Pacing)

#[tokio::test]
async fn proxy_mitm_https_compression_and_proxy_url_validation() {
    // Proxy URL validation edge cases
    assert!(validate_proxy_url("http://127.0.0.1:8080").is_ok());
    assert!(validate_proxy_url("socks5://user:pass@127.0.0.1:1080").is_ok());
    assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());
    assert!(validate_proxy_url("http://").is_err());
    assert!(validate_proxy_url("127.0.0.1:8080").is_err());

    let tmp = TempDir::new("proxy-mitm");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;

    let origin_ln = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls origin");
    let origin_addr = origin_ln.local_addr().expect("origin addr");
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(|req: Request<Incoming>| async move {
                            let path = req.uri().path().to_owned();
                            let has_proxy_auth = req.headers().get("proxy-authorization").is_some();
                            let resp = match path.as_str() {
                                "/br" => build_resp(
                                    "text/plain",
                                    Some("br"),
                                    Bytes::from_static(BROTLI_SAMPLE),
                                ),
                                _ => build_resp(
                                    "text/plain",
                                    None,
                                    Bytes::from(format!("ok:proxy_auth={has_proxy_auth}")),
                                ),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }),
                    )
                    .await;
            });
        }
    });

    let cli = proxy_client(&tr);
    let req = cli
        .get(format!("https://localhost:{}/br", origin_addr.port()))
        .send();
    let resp = timeout(TEST_TIMEOUT, req)
        .await
        .expect("https timeout")
        .expect("https execute");
    let raw_wire = resp.bytes().await.expect("https body");
    assert_eq!(&raw_wire[..], BROTLI_SAMPLE);

    // FTS indexed decoded brotli body!
    let found = tr
        .response_containing(&["compressed-brotli-needle-000".to_owned()], 0, i64::MAX)
        .expect("fts br search");
    assert!(found.is_some());
    assert_eq!(tr.count().expect("count"), 1);
    // The row carries the request's HTTP version and the upstream address.
    let (rows, _) = tr
        .page(
            &PageQuery {
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            0,
            10,
        )
        .expect("page");
    let meta = tr.meta(&rows[0].id).expect("meta");
    assert_eq!(meta.proto, "HTTP/1.1");
    assert_eq!(meta.ip, "127.0.0.1");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

// ---------------------------------------------------------------- 7. SOCKS5 TCP + UDP + Transparent TCP

#[tokio::test]
async fn socks5_tcp_udp_and_transparent_tcp_relay() {
    // Unit checks: SOCKS5 UDP packet parser/builder
    let pkt = build_socks5_udp_packet(Ipv4Addr::new(10, 0, 0, 5), 5353, b"dns-q").expect("build");
    let (atyp, host, port, payload) = parse_socks5_udp_header(&pkt).expect("parse");
    assert_eq!(atyp, 1);
    assert_eq!(host, "10.0.0.5");
    assert_eq!(port, 5353);
    assert_eq!(payload, b"dns-q");
    assert_eq!(
        parse_socks5_udp_header(&[0, 1, 0, 1, 1, 2, 3, 4, 0, 53]),
        Err(Socks5UdpError::BadReserved)
    );
    assert_eq!(
        parse_socks5_udp_header(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53]),
        Err(Socks5UdpError::Fragmented)
    );
    assert_eq!(
        parse_socks5_udp_header(&[
            0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53
        ]),
        Err(Socks5UdpError::UnsupportedAtyp)
    );

    // Unit checks: parse_original_dst_ipv4 + is_self_redirect
    let mut sa_v4 = [0u8; 16];
    sa_v4[0..2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
    sa_v4[2..4].copy_from_slice(&8443u16.to_be_bytes());
    sa_v4[4..8].copy_from_slice(&[203, 0, 113, 7]);
    let (ip, p) = parse_original_dst_ipv4(&sa_v4).expect("parse AF_INET");
    assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 7));
    assert_eq!(p, 8443);

    let mut sa_v6 = [0u8; 16];
    sa_v6[0..2].copy_from_slice(&10u16.to_ne_bytes()); // Linux AF_INET6
    assert!(matches!(
        parse_original_dst_ipv4(&sa_v6),
        Err(TransparentTcpError::Ipv6Unsupported)
    ));
    assert!(parse_original_dst_ipv4(&[0u8; 4]).is_err());

    let listen_sa = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1081));
    assert!(is_self_redirect(Ipv4Addr::LOCALHOST, 1081, listen_sa));
    assert!(!is_self_redirect(Ipv4Addr::LOCALHOST, 8080, listen_sa));

    let tmp = TempDir::new("socks5-transparent");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");

    // Outside Linux and macOS, start_transparent_tcp without a custom orig_dst is refused.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let err = tr
            .start_transparent_tcp(TransparentTcpConfig {
                addr: "127.0.0.1:0".to_owned(),
                ..TransparentTcpConfig::default()
            })
            .await
            .expect_err("an unsupported OS rejects default transparent TCP");
        assert!(matches!(
            err,
            kage_proxy::Error::TransparentTcp(TransparentTcpError::Unsupported)
        ));
    }

    // Live TCP echo target
    let echo_ln = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo");
    let echo_addr = echo_ln.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Transparent TCP relay using injected orig_dst hook (works cross-platform!)
    let target_v4 = match echo_addr {
        SocketAddr::V4(v4) => v4,
        _ => panic!("expected v4"),
    };
    let dial_fn: DialFn = Arc::new(|_cancel: CancellationToken, _net: String, addr: String| {
        Box::pin(async move {
            let s = TcpStream::connect(&addr).await?;
            Ok(Box::new(s) as BoxConn)
        })
    });
    let t_addr = tr
        .start_transparent_tcp(TransparentTcpConfig {
            addr: "127.0.0.1:0".to_owned(),
            dial_context: Some(dial_fn.clone()),
            orig_dst: Some(Arc::new(move |_| {
                Ok((*target_v4.ip(), i32::from(target_v4.port())))
            })),
            ..TransparentTcpConfig::default()
        })
        .await
        .expect("start transparent with orig_dst");

    let mut t_conn = timeout(TEST_TIMEOUT, TcpStream::connect(&t_addr))
        .await
        .expect("connect timeout")
        .expect("connect transparent");
    t_conn.write_all(b"transparent-ping").await.expect("write");
    let mut t_buf = [0u8; 32];
    let n = timeout(TEST_TIMEOUT, t_conn.read(&mut t_buf))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(&t_buf[..n], b"transparent-ping");
    drop(t_conn);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (t_rows, t_total) = tr
        .list_raw_tcp_streams(&RawTcpFilter::default())
        .expect("list transparent tcp");
    assert_eq!(t_total, 1);
    assert_eq!(t_rows[0].protocol, "tcp");
    assert_eq!(t_rows[0].c2s_preview, b"transparent-ping");

    // Live SOCKS5 UDP ASSOCIATE relay
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let udp_echo_addr = udp_echo.local_addr().expect("udp echo addr");
    let udp_echo_v4 = match udp_echo_addr {
        SocketAddr::V4(v4) => v4,
        _ => panic!("expected v4"),
    };
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
            let mut reply = b"udp-echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&reply, src).await;
        }
    });

    let resolver: Udp4ResolverFn = Arc::new(move |_cancel: CancellationToken, _addr: String| {
        Box::pin(async move { Ok(udp_echo_v4) })
    });
    let s5_addr = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            enable_udp: true,
            dial_context: Some(dial_fn),
            resolve_udp4: Some(resolver),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");

    let mut ctrl = TcpStream::connect(&s5_addr).await.expect("connect socks5");
    ctrl.write_all(&[5, 1, 0]).await.expect("greet");
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.expect("greet resp");
    assert_eq!(g, [5, 0]);
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp assoc");
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.expect("assoc rep");
    assert_eq!(rep[1], 0);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_sa = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay_port));

    let client_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");
    let req_pkt =
        build_socks5_udp_packet(*udp_echo_v4.ip(), udp_echo_v4.port(), b"hi-udp").expect("pkt");
    client_udp
        .send_to(&req_pkt, relay_sa)
        .await
        .expect("send udp");
    let mut rbuf = [0u8; 512];
    let (rn, _) = timeout(TEST_TIMEOUT, client_udp.recv_from(&mut rbuf))
        .await
        .expect("udp recv timeout")
        .expect("udp recv");
    let (_, _, _, rpayload) = parse_socks5_udp_header(&rbuf[..rn]).expect("parse udp reply");
    assert_eq!(rpayload, b"udp-echo:hi-udp");
    drop(ctrl);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (_, udp_total) = tr
        .list_raw_udp_datagrams(&RawUdpFilter::default())
        .expect("list udp");
    assert_eq!(udp_total, 2, "expected c2s + s2c UDP datagrams");

    echo_task.abort();
    udp_task.abort();
    tr.close().expect("close");
}

/// Serves `ok:<path>` over HTTP/1, on TLS when `tls` is given, until aborted.
async fn spawn_origin(tls: Option<TlsAcceptor>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = ln.local_addr().expect("origin addr");
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = Bytes::from(format!("ok:{}", req.uri().path()));
                    Ok::<_, std::convert::Infallible>(build_resp("text/plain", None, body))
                });
                let h1 = hyper::server::conn::http1::Builder::new();
                match tls {
                    Some(acc) => {
                        if let Ok(s) = acc.accept(tcp).await {
                            let _ = h1.serve_connection(TokioIo::new(s), svc).await;
                        }
                    }
                    None => {
                        let _ = h1.serve_connection(TokioIo::new(tcp), svc).await;
                    }
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn socks5_https_is_decrypted_and_recorded() {
    let tmp = TempDir::new("socks5-mitm");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (tls_addr, tls_task) = spawn_origin(Some(TlsAcceptor::from(make_localhost_tls()))).await;
    let (plain_addr, plain_task) = spawn_origin(None).await;

    let s5_addr = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");
    // SOCKS5 credentials tag the connection like a proxy's Basic credentials do.
    let cli = client_via(&tr, &format!("socks5h://kage:t9-i1@{s5_addr}"));
    let https = format!("https://localhost:{}/secure", tls_addr.port());
    let body = timeout(TEST_TIMEOUT, async {
        cli.get(&https).send().await?.text().await
    })
    .await
    .expect("https timeout")
    .expect("https via socks5");
    assert_eq!(body, "ok:/secure");
    let plain = format!("http://127.0.0.1:{}/plain", plain_addr.port());
    let body = timeout(TEST_TIMEOUT, async {
        cli.get(&plain).send().await?.text().await
    })
    .await
    .expect("http timeout")
    .expect("http via socks5");
    assert_eq!(body, "ok:/plain");
    // Plain HTTP goes over the connection SOCKS5 dialed, whatever the Host header names.
    let body = timeout(TEST_TIMEOUT, async {
        cli.get(&plain)
            .header("Host", "elsewhere.invalid")
            .send()
            .await?
            .text()
            .await
    })
    .await
    .expect("pinned timeout")
    .expect("http with foreign Host via socks5");
    assert_eq!(body, "ok:/plain");
    drop(cli);

    // A server-first protocol is relayed once the client stays silent past the peek timeout.
    let banner_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind banner");
    let banner_addr = banner_ln.local_addr().expect("banner addr");
    let banner_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = banner_ln.accept().await {
            let _ = s.write_all(b"220 ready\r\n").await;
            let mut buf = [0u8; 16];
            let _ = s.read(&mut buf).await;
        }
    });
    let mut s5 = TcpStream::connect(&s5_addr).await.expect("connect socks5");
    s5.write_all(&[5, 1, 2]).await.expect("greet");
    let mut g = [0u8; 2];
    s5.read_exact(&mut g).await.expect("greet resp");
    s5.write_all(b"\x01\x04kage\x05t9-i2").await.expect("login");
    s5.read_exact(&mut g).await.expect("login resp");
    assert_eq!(g, [1, 0]);
    let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
    connect.extend_from_slice(&banner_addr.port().to_be_bytes());
    s5.write_all(&connect).await.expect("connect req");
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).await.expect("connect rep");
    assert_eq!(rep[1], 0);
    let mut banner = [0u8; 11];
    timeout(TEST_TIMEOUT, s5.read_exact(&mut banner))
        .await
        .expect("banner timeout")
        .expect("banner");
    assert_eq!(&banner, b"220 ready\r\n");
    drop(s5);
    banner_task.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    tr.flush();

    let (rows, total) = tr.page(&PageQuery::default(), 0, 10).expect("page");
    assert_eq!(total, 3, "{rows:?}");
    let mut urls: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|r| (r.method.as_str(), r.url.as_str(), r.tag.as_str()))
        .collect();
    urls.sort_unstable();
    assert_eq!(
        urls,
        [
            ("GET", plain.as_str(), "t9-i1"),
            ("GET", "http://elsewhere.invalid/plain", "t9-i1"),
            ("GET", https.as_str(), "t9-i1"),
        ]
    );
    let (raw_rows, raw_total) = tr
        .list_raw_tcp_streams(&RawTcpFilter::default())
        .expect("list raw tcp");
    assert_eq!(raw_total, 1, "only the server-first stream stays raw");
    assert_eq!(raw_rows[0].s2c_preview, b"220 ready\r\n");
    assert_eq!(raw_rows[0].tag, "t9-i2", "the login names who sent it");

    // With MITM off the tunnel stays an opaque raw stream.
    let tmp_raw = TempDir::new("socks5-raw");
    let tr_raw = Traffic::open(tmp_raw.path(), TrafficOptions::new("")).expect("open raw");
    let raw_addr = tr_raw
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            mitm: false,
            ..Socks5Config::default()
        })
        .await
        .expect("start raw socks5");
    let cli = client_via(&tr_raw, &format!("socks5h://{raw_addr}"));
    let body = timeout(TEST_TIMEOUT, async {
        cli.get(&plain).send().await?.text().await
    })
    .await
    .expect("raw timeout")
    .expect("http via raw socks5");
    assert_eq!(body, "ok:/plain");
    drop(cli);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (raw_rows, raw_total) = tr_raw
        .list_raw_tcp_streams(&RawTcpFilter::default())
        .expect("list raw tcp");
    assert_eq!(raw_total, 1);
    assert!(raw_rows[0].c2s_preview.starts_with(b"GET /plain"));
    assert_eq!(tr_raw.count().expect("count"), 0);
    tr_raw.close().expect("close raw");

    tls_task.abort();
    plain_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// Opens a SOCKS5 CONNECT to `target` (no auth, IPv4); returns the stream and the reply code.
async fn socks_connect(s5: &str, target: SocketAddr) -> (TcpStream, u8) {
    let SocketAddr::V4(v4) = target else {
        panic!("IPv4 target expected");
    };
    let mut s = TcpStream::connect(s5).await.expect("connect socks5");
    s.write_all(&[5, 1, 0]).await.expect("greet");
    let mut g = [0u8; 2];
    s.read_exact(&mut g).await.expect("greet resp");
    let mut connect = vec![5, 1, 0, 1];
    connect.extend_from_slice(&v4.ip().octets());
    connect.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&connect).await.expect("connect req");
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("connect rep");
    (s, rep[1])
}

#[tokio::test]
async fn socks5_mitm_idle_tunnel_closes_and_frees_permit() {
    let tmp = TempDir::new("socks5-mitm-idle");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (addr, origin_task) = spawn_origin(None).await;
    let s5 = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            max_concurrent: 1,
            idle_timeout: Duration::from_millis(500),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");

    let (mut a, rep) = socks_connect(&s5, addr).await;
    assert_eq!(rep, 0);
    a.write_all(format!("GET /one HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .expect("write request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(7).any(|w| w == b"ok:/one") {
        let n = timeout(TEST_TIMEOUT, a.read(&mut chunk))
            .await
            .expect("response timeout")
            .expect("read response");
        assert!(n > 0, "tunnel closed before the response");
        buf.extend_from_slice(&chunk[..n]);
    }
    // The keep-alive tunnel holds the only permit.
    let (_b, rep) = socks_connect(&s5, addr).await;
    assert_eq!(rep, 0x01);
    // Once idle, the tunnel ends.
    let ended = timeout(TEST_TIMEOUT, a.read(&mut chunk))
        .await
        .expect("idle tunnel was not closed");
    assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_c, rep) = socks_connect(&s5, addr).await;
    assert_eq!(rep, 0, "the permit was not freed");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn socks5_mitm_wss_redials_through_socks5_dialer() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::handshake::server::{Request as WsReq, Response as WsResp};

    let tmp = TempDir::new("socks5-mitm-wss");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;

    let wss_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind wss");
    let wss_addr = wss_ln.local_addr().expect("wss addr");
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_bg = Arc::clone(&seen);
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let wss_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = wss_ln.accept().await {
            let acc = acceptor.clone();
            let seen = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let cb = |_: &WsReq, resp: WsResp| {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(resp)
                };
                if let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tls, cb).await {
                    use futures_util::StreamExt;
                    let _ = ws.next().await;
                    let _ = ws.close(None).await;
                }
            });
        }
    });

    let dials = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let dials_bg = Arc::clone(&dials);
    let direct = kage_proxy::direct_dialer();
    let dial_fn: DialFn = Arc::new(move |cancel, network, addr| {
        dials_bg.lock().expect("dial log").push(addr.clone());
        direct(cancel, network, addr)
    });
    let s5 = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            dial_context: Some(dial_fn),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");

    let (tunnel, rep) = socks_connect(&s5, wss_addr).await;
    assert_eq!(rep, 0);
    let ca_pem = fs::read(tr.ca_cert_path()).expect("read ca");
    let mut roots = rustls::RootCertStore::empty();
    for block in pem::parse_many(&ca_pem).expect("parse ca pem") {
        if block.tag() == "CERTIFICATE" {
            roots
                .add(rustls_pki_types::CertificateDer::from(
                    block.into_contents(),
                ))
                .expect("add root");
        }
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = timeout(
        TEST_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)).connect(
            rustls_pki_types::ServerName::try_from("localhost").expect("sni"),
            tunnel,
        ),
    )
    .await
    .expect("wss tls timeout")
    .expect("wss tls ok");

    let port = wss_addr.port();
    let mut ws_req = format!("wss://localhost:{port}/ws")
        .into_client_request()
        .expect("ws req");
    // The upgrade names another host; the re-dial still goes to the tunnel's target.
    ws_req.headers_mut().insert(
        http::header::HOST,
        http::HeaderValue::from_str(&format!("elsewhere.invalid:{port}")).expect("host"),
    );
    let (mut ws, _) = timeout(TEST_TIMEOUT, tokio_tungstenite::client_async(ws_req, tls))
        .await
        .expect("wss handshake timeout")
        .expect("wss handshake ok");
    let _ = ws.close(None).await;

    assert!(seen.load(std::sync::atomic::Ordering::SeqCst));
    let target = format!("127.0.0.1:{port}");
    assert_eq!(
        *dials.lock().expect("dial log"),
        [target.clone(), target],
        "both dials go through the SOCKS5 dialer to the tunnel's target"
    );

    wss_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[cfg(feature = "browser-fingerprint")]
#[tokio::test]
async fn client_fingerprints_dedupe_and_fingerprint_replay() {
    let tmp = TempDir::new("fp-dedupe");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (addr, origin_task) = spawn_origin(Some(TlsAcceptor::from(make_localhost_tls()))).await;
    let base = format!("https://localhost:{}", addr.port());
    for path in ["/a", "/b"] {
        // A fresh client per request: two TLS connections, two hellos.
        let body = timeout(TEST_TIMEOUT, async {
            proxy_client(&tr)
                .get(format!("{base}{path}"))
                .send()
                .await?
                .text()
                .await
        })
        .await
        .expect("request timeout")
        .expect("request");
        assert_eq!(body, format!("ok:{path}"));
    }
    tr.flush();

    let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
    let fps: i64 = conn
        .query_row("SELECT COUNT(*) FROM client_fingerprints", [], |r| r.get(0))
        .expect("count fingerprints");
    assert_eq!(fps, 1, "one row per client configuration");
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT id,fp_id FROM exchanges ORDER BY url")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(rows.len(), 2);
    assert!(!rows[0].1.is_empty());
    assert_eq!(rows[0].1, rows[1].1);
    drop(conn);

    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("{base}/c"),
                mode: ReplayMode::Fingerprint,
                parent_id: rows[0].0.clone(),
                headers: vec![ReplayHeader {
                    name: "Connection".into(),
                    value: "keep-alive".into(),
                }],
                ..Default::default()
            },
            Some(tokio::time::Instant::now() + TEST_TIMEOUT),
        )
        .await
        .expect("fingerprint replay");
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"ok:/c");
    assert_eq!(res.mode_used, ReplayMode::Fingerprint);
    assert!(res.ja4.starts_with("t13"), "{}", res.ja4);
    // The recorded replay shows the fingerprint it was sent with.
    let replayed = tr
        .exchange_fingerprint_summary(&res.exchange_id)
        .expect("fingerprint summary")
        .expect("replay linked to its fingerprint");
    assert_eq!(replayed.ja4, res.ja4);

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// A TLS origin offering `h2` and `http/1.1` that serves HTTP/1.1 and reports the ALPN each
/// connection negotiated.
#[cfg(feature = "browser-fingerprint")]
async fn spawn_alpn_origin() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let mut cfg = (*make_localhost_tls()).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = ln.local_addr().expect("origin addr");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let (acc, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let Ok(s) = acc.accept(tcp).await else {
                    return;
                };
                let alpn = s.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
                let _ = tx.send(alpn);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(build_resp(
                        "text/plain",
                        None,
                        Bytes::from_static(b"ok"),
                    ))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, rx, task)
}

#[cfg(feature = "browser-fingerprint")]
#[tokio::test]
async fn fingerprint_replay_honors_explicit_http1() {
    let tmp = TempDir::new("fp-http1");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    // Recorded against an HTTP/1.1-only origin: the client's hello (and its ALPN list) is kept.
    let (rec_addr, rec_task) = spawn_origin(Some(TlsAcceptor::from(make_localhost_tls()))).await;
    timeout(
        TEST_TIMEOUT,
        proxy_client(&tr)
            .get(format!("https://localhost:{}/a", rec_addr.port()))
            .send(),
    )
    .await
    .expect("request timeout")
    .expect("request");
    tr.flush();
    let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
    let parent: String = conn
        .query_row(
            "SELECT id FROM exchanges WHERE fp_id<>'' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("a fingerprinted exchange");
    drop(conn);

    let (addr, mut alpns, origin_task) = spawn_alpn_origin().await;
    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("https://localhost:{}/b", addr.port()),
                mode: ReplayMode::Fingerprint,
                parent_id: parent,
                http_version: Some(ReplayHttp::Http1),
                ..Default::default()
            },
            Some(tokio::time::Instant::now() + TEST_TIMEOUT),
        )
        .await
        .expect("fingerprint replay");
    assert_eq!(res.http_version, ReplayHttp::Http1);
    assert_eq!(res.body, b"ok");
    assert_eq!(
        alpns.recv().await.expect("origin saw a connection"),
        b"http/1.1"
    );

    origin_task.abort();
    rec_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

// ---------------------------------------------------------------- 8. HAR 1.2 & Archive v1/v2

#[test]
fn har_and_archive_roundtrip_and_caps() {
    let tmp1 = TempDir::new("har-arch-1");
    let tmp2 = TempDir::new("har-arch-2");
    let tr1 = Traffic::open(tmp1.path(), TrafficOptions::new("")).expect("open 1");
    let tr2 = Traffic::open(tmp2.path(), TrafficOptions::new("")).expect("open 2");

    let har_doc = r#"{"log":{"version":"1.2","entries":[
      {"startedDateTime":"2026-01-02T03:04:05Z","request":{"method":"POST","url":"https://u:pw@arch.test/api?k=1","httpVersion":"HTTP/1.1","headers":[{"name":"X-A","value":"1"}],"postData":{"text":"body1"}},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"text/plain"}],"content":{"size":4,"mimeType":"text/plain","text":"AAH+/w==","encoding":"base64"}},"_satoExchangeId":"custom-ex-1"}
    ]}}"#;
    let imp1 = tr1
        .import_har(har_doc.as_bytes(), HarImportOptions::default())
        .expect("import har");
    assert_eq!(imp1.imported, 1);
    assert_eq!(imp1.failed, 0);

    // Reimport dedupes
    let imp2 = tr1
        .import_har(har_doc.as_bytes(), HarImportOptions::default())
        .expect("reimport har");
    assert_eq!(imp2.skipped, 1);

    // Export redacts userinfo and encodes binary as base64
    let (exported, meta) = tr1
        .export_har(
            &PageQuery {
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            HarExportOptions::default(),
        )
        .expect("export har");
    assert_eq!(meta.exported, 1);
    let entry = &exported.log.expect("log").entries.expect("entries")[0];
    assert_eq!(entry.request.url, "https://arch.test/api?k=1");
    assert_eq!(entry.response.content.encoding, "base64");
    assert_eq!(entry.response.content.text, "AAH+/w==");

    // Archive v2 export -> import into tr2
    let blob_stage = TempDir::new("arch-blobs");
    let exported_cnt = tr1
        .export_hosts(&["arch.test".to_owned()], blob_stage.path())
        .expect("export_hosts");
    assert_eq!(exported_cnt, 1);
    let imported = tr2
        .import_archive(blob_stage.path())
        .expect("import_archive v2");
    assert_eq!(imported, 1);
    assert_eq!(tr2.count().expect("tr2 count"), 1);

    // Archive v1 compatibility
    let v1_dir = TempDir::new("arch-v1");
    let v1 = ArchiveSnapshot {
        version: 1,
        exchanges: Some(vec![ArchiveExchange {
            id: "v1-ex-1".to_owned(),
            ts: 1735689600,
            host: "v1.test".to_owned(),
            method: "GET".to_owned(),
            url_template: "/v1".to_owned(),
            url: "https://v1.test/v1".to_owned(),
            status: 200,
            content_type: "text/plain".to_owned(),
            req_len: 0,
            resp_len: 2,
            req_head: "GET /v1 HTTP/1.1\n".to_owned(),
            resp_head: "HTTP 200\n".to_owned(),
            resp_body: b"ok".to_vec(),
            ..ArchiveExchange::default()
        }]),
        blobs: None,
    };
    let v1_bytes = serde_json::to_vec(&v1).expect("marshal v1");
    fs::write(v1_dir.path().join("traffic.json"), v1_bytes).expect("write v1 json");
    assert_eq!(tr2.import_archive(v1_dir.path()).expect("v1 import"), 1);
    assert!(tr2.exchange_exists("v1-ex-1").expect("v1 exists"));

    tr1.close().expect("close 1");
    tr2.close().expect("close 2");
}

// ---------------------------------------------------------------- 10. Security Review Regression Tests (P0/P1/P2)

#[tokio::test]
async fn socks5_udp_close_during_inflight_datagram_releases_permit() {
    // P0-1: When the TCP control socket closes while c2s_fut is awaiting a slow DNS/egress step,
    // level-triggered watch + child token cancellation must abort the resolver immediately and
    // release the semaphore permit so subsequent associations succeed.
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    let tmp = TempDir::new("p0-udp-close");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");

    let entered = Arc::new(Notify::new());
    let seen_ctx: Arc<std::sync::Mutex<Option<CancellationToken>>> =
        Arc::new(std::sync::Mutex::new(None));
    let entered_cb = Arc::clone(&entered);
    let seen_ctx_cb = Arc::clone(&seen_ctx);
    let first_call = Arc::new(AtomicBool::new(true));
    let first_cb = Arc::clone(&first_call);

    let resolver: Udp4ResolverFn = Arc::new(move |ctx: CancellationToken, _addr: String| {
        let entered = Arc::clone(&entered_cb);
        let seen_ctx = Arc::clone(&seen_ctx_cb);
        let is_first = first_cb.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            if is_first {
                *seen_ctx.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx.clone());
                entered.notify_waiters();
                ctx.cancelled().await;
                Err(DialError::Other("cancelled".into()))
            } else {
                Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999))
            }
        })
    });

    let s5_addr = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            max_concurrent: 1,
            enable_udp: true,
            resolve_udp4: Some(resolver),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");

    // Association #1 takes the ONLY concurrency permit.
    let mut ctrl1 = TcpStream::connect(&s5_addr).await.expect("connect 1");
    ctrl1.write_all(&[5, 1, 0]).await.expect("greet 1");
    let mut g = [0u8; 2];
    ctrl1.read_exact(&mut g).await.expect("greet resp 1");
    ctrl1
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("assoc 1");
    let mut rep = [0u8; 10];
    ctrl1.read_exact(&mut rep).await.expect("assoc rep 1");
    assert_eq!(rep[1], 0);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_sa = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay_port));

    // Send a datagram so c2s_fut enters the blocking resolver.
    let cli_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let pkt = build_socks5_udp_packet(Ipv4Addr::new(10, 0, 0, 1), 53, b"slow-q").expect("pkt");
    cli_udp.send_to(&pkt, relay_sa).await.expect("send udp");
    timeout(TEST_TIMEOUT, entered.notified())
        .await
        .expect("resolver should be entered");

    // Close TCP control socket while resolver is blocked in-flight!
    drop(ctrl1);

    // Association #2 MUST acquire the released permit promptly (proving no leak/hang).
    let mut acquired = false;
    for _ in 0..40 {
        let mut ctrl2 = TcpStream::connect(&s5_addr).await.expect("connect 2");
        ctrl2.write_all(&[5, 1, 0]).await.expect("greet 2");
        ctrl2.read_exact(&mut g).await.expect("greet resp 2");
        ctrl2
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("assoc 2");
        ctrl2.read_exact(&mut rep).await.expect("assoc rep 2");
        if rep[1] == 0 {
            acquired = true;
            drop(ctrl2);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        seen_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled),
        "association close must cancel in-flight resolver token"
    );
    assert!(
        acquired,
        "second UDP ASSOCIATE must acquire the released semaphore permit"
    );

    tr.close().expect("close");
}

/// Counts pacing calls; marks connections whose proxy credentials use the user `count-pace`.
#[derive(Default)]
struct CountingPacer {
    waits: std::sync::Mutex<Vec<String>>,
    acquires: std::sync::atomic::AtomicUsize,
}

impl Pacer for CountingPacer {
    fn is_off(&self) -> bool {
        false
    }

    fn key(&self, scheme: &str, host: &str, port: Option<u16>) -> String {
        format!("{scheme}://{host}:{}", port.unwrap_or(0))
    }

    fn wait<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), Box<dyn std::error::Error + Send + Sync>>> {
        self.waits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(key.to_owned());
        Box::pin(async { Ok(()) })
    }

    fn acquire<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<PaceGuard, Box<dyn std::error::Error + Send + Sync>>> {
        self.acquires
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(Box::new(()) as PaceGuard) })
    }

    fn is_pace_marker(&self, proxy_authorization: &str) -> bool {
        use base64::Engine as _;
        let Some(enc) = proxy_authorization.strip_prefix("Basic ") else {
            return false;
        };
        base64::engine::general_purpose::STANDARD
            .decode(enc.trim())
            .is_ok_and(|dec| dec.starts_with(b"count-pace:"))
    }

    fn pace_user(&self) -> &str {
        "count-pace"
    }
}

#[tokio::test]
async fn paced_connect_uses_pacer() {
    // An HTTPS CONNECT marked with the pacer's Proxy-Authorization keeps its mark across the
    // CONNECT upgrade: the inner request is paced once and reaches the origin without the
    // Proxy-Authorization header.
    let pacer = Arc::new(CountingPacer::default());
    let tmp = TempDir::new("paced-connect");
    let (tr, proxy_task) =
        open_live_traffic_with(tmp.path(), Some(Arc::clone(&pacer) as Arc<dyn Pacer>)).await;

    let origin_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_ln.local_addr().expect("origin addr");
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(|req: Request<Incoming>| async move {
                            let has_pa = req.headers().get("proxy-authorization").is_some();
                            Ok::<_, std::convert::Infallible>(build_resp(
                                "text/plain",
                                None,
                                Bytes::from(format!("pa={has_pa}")),
                            ))
                        }),
                    )
                    .await;
            });
        }
    });

    let marked_proxy = tr
        .proxy_addr()
        .replacen("http://", "http://count-pace:count-pace@", 1);
    let cli = client_via(&tr, &marked_proxy);

    let target_url = format!("https://localhost:{}/paced", origin_addr.port());
    let resp = timeout(TEST_TIMEOUT, cli.get(&target_url).send())
        .await
        .expect("https timeout")
        .expect("https ok");
    let body = resp.bytes().await.expect("https body");
    assert_eq!(
        &body[..],
        b"pa=false",
        "Proxy-Authorization must be stripped"
    );

    let expected_key = format!("https://localhost:{}", origin_addr.port());
    let waits = pacer
        .waits
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(
        waits,
        vec![expected_key],
        "the inner request is paced exactly once"
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// A browser sends its proxy credentials only when asked, so its port says whose traffic it is.
#[tokio::test]
async fn a_tagged_port_names_the_source_of_all_its_traffic() {
    let tmp = TempDir::new("tagged-port");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let main_addr = tr.proxy_addr();

    let origin_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = origin_ln.local_addr().expect("origin addr").port();
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let answer = service_fn(|req: Request<Incoming>| async move {
                    assert!(!req.headers().contains_key("proxy-authorization"));
                    let body = Bytes::from_static(b"ok");
                    Ok::<_, std::convert::Infallible>(build_resp("text/plain", None, body))
                });
                let http = hyper::server::conn::http1::Builder::new();
                let mut first = [0u8; 1];
                let _ = tcp.peek(&mut first).await;
                if first[0] == 0x16 {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = http.serve_connection(TokioIo::new(tls), answer).await;
                } else {
                    let _ = http.serve_connection(TokioIo::new(tcp), answer).await;
                }
            });
        }
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind port");
    let tagged = format!("http://{}", ln.local_addr().expect("addr"));
    let serving = Arc::clone(&tr);
    let port_task = tokio::spawn(async move { serving.serve_tagged(ln, "t7-browser").await });
    assert_eq!(
        tr.proxy_addr(),
        main_addr,
        "the proxy keeps its own address"
    );

    let other = |proxy: &str| proxy.replacen("http://", "http://u:t9-i1@", 1);
    for (proxy, path) in [
        (tagged.clone(), "silent"),
        (other(&tagged), "claims-another"),
        (other(&main_addr), "main-port"),
        (main_addr, "main-silent"),
    ] {
        let client = client_via(&tr, &proxy);
        for scheme in ["http", "https"] {
            let url = format!("{scheme}://localhost:{port}/{path}-{scheme}");
            let answer = client.get(&url).send().await;
            let answer = answer.unwrap_or_else(|e| panic!("{url}: {e:?}"));
            assert_eq!(answer.status(), 200, "{url}");
        }
    }
    let (rows, _) = tr.page(&PageQuery::default(), 0, 50).expect("rows");
    let tags: BTreeMap<&str, &str> = rows
        .iter()
        .map(|r| (r.url.rsplit('/').next().unwrap_or_default(), r.tag.as_str()))
        .collect();
    let expected = [
        ("claims-another-http", "t7-browser"),
        ("claims-another-https", "t7-browser"),
        ("main-port-http", "t9-i1"),
        ("main-port-https", "t9-i1"),
        ("main-silent-http", ""),
        ("main-silent-https", ""),
        ("silent-http", "t7-browser"),
        ("silent-https", "t7-browser"),
    ];
    assert_eq!(tags, BTreeMap::from(expected));

    tr.close().expect("close");
    port_task.abort();
    origin_task.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn replay_nonce_stripped_on_large_body_and_wss() {
    // P1-3: Both >= 5 MiB streaming POST requests and wss:// upgrade requests carrying
    // X-Kage-Replay-Nonce must strip the header in Requestheaders before forwarding upstream.
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::handshake::server::{Request as WsReq, Response as WsResp};

    let tmp = TempDir::new("p1-3-nonce-strip");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;

    // A. HTTP origin checking X-Kage-Replay-Nonce on >= 5 MiB POST.
    let http_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_ln.local_addr().expect("http addr");
    let http_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = http_ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|req: Request<Incoming>| async move {
                            let leaked = req.headers().get(REPLAY_NONCE_HEADER).is_some();
                            let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                            Ok::<_, std::convert::Infallible>(build_resp(
                                "text/plain",
                                None,
                                Bytes::from(format!("leaked={leaked}")),
                            ))
                        }),
                    )
                    .await;
            });
        }
    });

    let cli = proxy_client(&tr);
    let large_body = vec![b'X'; (5 << 20) + 128];
    let big_req = cli
        .post(format!("http://{http_addr}/large"))
        .header(REPLAY_NONCE_HEADER, "secret-replay-nonce-large")
        .body(large_body)
        .send();
    let big_resp = timeout(TEST_TIMEOUT, big_req)
        .await
        .expect("large timeout")
        .expect("large ok");
    let big_out = big_resp.bytes().await.expect("large body");
    assert_eq!(
        &big_out[..],
        b"leaked=false",
        ">= 5 MiB request must strip X-Kage-Replay-Nonce upstream"
    );

    // B. WSS origin checking X-Kage-Replay-Nonce on wss:// upgrade.
    let wss_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind wss");
    let wss_addr = wss_ln.local_addr().expect("wss addr");
    let wss_leaked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wss_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wss_leaked_bg = Arc::clone(&wss_leaked);
    let wss_seen_bg = Arc::clone(&wss_seen);
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let wss_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = wss_ln.accept().await {
            let acc = acceptor.clone();
            let leaked = Arc::clone(&wss_leaked_bg);
            let seen = Arc::clone(&wss_seen_bg);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let cb = |req: &WsReq, resp: WsResp| {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                    if req.headers().get(REPLAY_NONCE_HEADER).is_some() {
                        leaked.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok(resp)
                };
                if let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tls, cb).await {
                    let _ = ws.next().await;
                    let _ = ws.close(None).await;
                }
            });
        }
    });

    // Establish CONNECT tunnel + TLS trusting proxy CA, then run WSS handshake with nonce header.
    let proxy_host_port = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let mut tunnel = TcpStream::connect(&proxy_host_port)
        .await
        .expect("connect proxy");
    let ws_authority = format!("localhost:{}", wss_addr.port());
    tunnel
        .write_all(
            format!("CONNECT {ws_authority} HTTP/1.1\r\nHost: {ws_authority}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write connect");
    let mut cbuf = Vec::new();
    let mut tmp_b = [0u8; 256];
    while !cbuf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(TEST_TIMEOUT, tunnel.read(&mut tmp_b))
            .await
            .expect("connect read timeout")
            .expect("connect read");
        assert!(n > 0);
        cbuf.extend_from_slice(&tmp_b[..n]);
    }
    let ca_pem = fs::read(tr.ca_cert_path()).expect("read ca");
    let mut roots = rustls::RootCertStore::empty();
    for block in pem::parse_many(&ca_pem).expect("parse ca pem") {
        if block.tag() == "CERTIFICATE" {
            roots
                .add(rustls_pki_types::CertificateDer::from(
                    block.into_contents(),
                ))
                .expect("add root");
        }
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = timeout(
        TEST_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)).connect(
            rustls_pki_types::ServerName::try_from("localhost").expect("sni"),
            tunnel,
        ),
    )
    .await
    .expect("wss tls timeout")
    .expect("wss tls ok");

    let mut ws_req = format!("wss://{ws_authority}/ws")
        .into_client_request()
        .expect("ws req");
    ws_req.headers_mut().insert(
        REPLAY_NONCE_HEADER,
        http::HeaderValue::from_static("secret-replay-nonce-wss"),
    );
    let (mut ws, _) = timeout(TEST_TIMEOUT, tokio_tungstenite::client_async(ws_req, tls))
        .await
        .expect("wss handshake timeout")
        .expect("wss handshake ok");
    let _ = ws.close(None).await;

    assert!(wss_seen.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        !wss_leaked.load(std::sync::atomic::Ordering::SeqCst),
        "wss:// upgrade must strip X-Kage-Replay-Nonce before forwarding upstream"
    );

    http_task.abort();
    wss_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[test]
fn host_deletes_leave_project_files_beside_the_store() {
    // The daemon opens the store at the project data dir itself: deletes must only touch
    // trees of recorded hosts, whatever names a caller passes.
    let tmp = TempDir::new("rm-project-files");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let kept = ["_vault", "_kaged", "scan", "desktop", "notes"];
    for d in kept {
        fs::create_dir_all(tmp.path().join(d)).expect("project dir");
        fs::write(tmp.path().join(d).join("f"), "x").expect("project file");
    }
    fs::write(tmp.path().join("kage.toml"), "x").expect("kage.toml");
    tr.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://gone.test/x".to_owned(),
        status: 200,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::new(),
        response_body: "x".to_owned(),
    })
    .expect("record");

    let hosts: Vec<String> = ["_vault", "_KAGED", "scan", "desktop", "notes", "kage.toml"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(tr.delete_hosts_exact(&hosts).expect("delete hosts"), 0);
    assert_eq!(
        tr.delete_hosts_exact(&["gone.test".to_owned()])
            .expect("delete recorded host"),
        1
    );
    tr.delete_all().expect("delete all");
    tr.close().expect("close");
    for d in kept {
        assert!(
            tmp.path().join(d).join("f").exists(),
            "{d} must survive host deletes"
        );
    }
    assert!(tmp.path().join("kage.toml").exists());
}

#[test]
fn reclaim_incremental_vacuum_frees_multiple_pages_per_step() {
    // P1-4: Verify `PRAGMA incremental_vacuum(8192)` via `exec` (exec_drain) frees >1 page
    // per chunk when deleting a host with many inline pages.
    let tmp = TempDir::new("p1-4-reclaim");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");

    let chunk = "R".repeat(8000);
    for i in 0..30 {
        tr.record_external(ExternalExchange {
            method: "GET".to_owned(),
            url: format!("https://bulky.test/item/{i}"),
            status: 200,
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            response_headers: BTreeMap::from([(
                "content-type".to_owned(),
                "text/plain".to_owned(),
            )]),
            response_body: format!("{chunk}-{i}"),
        })
        .expect("record bulky");
    }
    tr.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://keeper.test/stay".to_owned(),
        status: 200,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
        response_body: "stay".to_owned(),
    })
    .expect("record keeper");

    // Deleting bulky.test creates >50 freelist pages and kicks off background `reclaim()`.
    let deleted = tr
        .delete_hosts_exact(&["bulky.test".to_owned()])
        .expect("delete_hosts_exact");
    assert_eq!(deleted, 30);

    // `close()` joins all reaping/reclaim background threads cleanly.
    tr.close().expect("close joins reclaim");

    let conn = Connection::open(tmp.path().join("_index/index.sqlite")).expect("open sqlite");
    let freelist: i32 = conn
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .expect("freelist_count");
    assert_eq!(
        freelist, 0,
        "incremental_vacuum via exec_drain must reclaim all freelist pages, found {freelist}"
    );
}

#[test]
fn import_archive_enforces_0700_dirs_and_0600_blobs() {
    // P1-5: Restored archive blobs must be written atomically with 0700 shard dirs & 0600 files.
    let tmp1 = TempDir::new("p1-5-src");
    let tmp2 = TempDir::new("p1-5-dst");
    let stage = TempDir::new("p1-5-stage");
    let tr1 = Traffic::open(tmp1.path(), TrafficOptions::new("")).expect("open 1");
    let tr2 = Traffic::open(tmp2.path(), TrafficOptions::new("")).expect("open 2");

    let big = "B".repeat(260 * 1024);
    tr1.record_external(ExternalExchange {
        method: "GET".to_owned(),
        url: "https://perm-arch.test/big".to_owned(),
        status: 200,
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        response_headers: BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
        response_body: big,
    })
    .expect("record big");

    assert_eq!(
        tr1.export_hosts(&["perm-arch.test".to_owned()], stage.path())
            .expect("export"),
        1
    );
    assert_eq!(tr2.import_archive(stage.path()).expect("import"), 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sha_root = tmp2.path().join("_blobs/sha256");
        let mut checked = 0usize;
        for shard in fs::read_dir(&sha_root).expect("read sha256") {
            let shard = shard.expect("shard");
            let dmode = fs::metadata(shard.path())
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700, "restored shard dir must be 0700");
            for f in fs::read_dir(shard.path()).expect("read shard") {
                let f = f.expect("blob");
                let fmode = fs::metadata(f.path())
                    .expect("file meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(fmode, 0o600, "restored blob file must be 0600");
                checked += 1;
            }
        }
        assert_eq!(checked, 1);
    }

    tr1.close().expect("close 1");
    tr2.close().expect("close 2");
}

#[test]
fn sqlite_failed_commit_does_not_poison_pool() {
    // P1-6: If `TxGuard::commit()` fails (e.g. deferred foreign-key violation at COMMIT time),
    // the transaction must be rolled back (or the connection discarded) so the pool is NOT left
    // in an open transaction state.
    let tmp = TempDir::new("p1-6-tx-commit");
    let db_path = tmp.path().join("test.sqlite");
    let pool = SqlitePool::open(&db_path).expect("open pool");
    pool.conn()
        .expect("conn")
        .exec_batch(
            "CREATE TABLE parents(id INTEGER PRIMARY KEY);\n\
             CREATE TABLE children(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);",
        )
        .expect("create schema");

    {
        let mut tx = pool.begin().expect("begin 1");
        tx.exec("INSERT INTO children(id, parent_id) VALUES (1, 999)", [])
            .expect("deferred FK insert succeeds before commit");
        let err = tx.commit().expect_err("commit must fail on deferred FK");
        assert!(
            matches!(
                &err,
                DbError::Sqlite(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == ErrorCode::ConstraintViolation
            ),
            "unexpected commit error: {err}"
        );
    }

    // Subsequent `begin()` + `commit()` on the same pool must succeed cleanly without
    // "cannot start a transaction within a transaction".
    let mut tx2 = pool.begin().expect("begin 2 must succeed");
    tx2.exec("INSERT INTO parents(id) VALUES (42)", [])
        .expect("insert parent");
    tx2.exec("INSERT INTO children(id, parent_id) VALUES (2, 42)", [])
        .expect("insert child");
    tx2.commit().expect("commit 2 must succeed");

    let count: i64 = pool
        .query_row("SELECT COUNT(*) FROM children", [], |r| r.get(0))
        .expect("count children");
    assert_eq!(count, 1);
    pool.close();
}

#[test]
fn legacy_path_traversal_rejected_in_get_export_hosts_and_export_har() {
    // P2-9: Malicious legacy `exchanges.path` values (`../outside`, `/etc/passwd`) must be
    // rejected in `get`, `export_hosts`, and `export_har`.
    let outer = TempDir::new("p2-9-outer");
    let store_dir = outer.path().join("store");
    let outside_dir = outer.path().join("outside");
    fs::create_dir_all(&store_dir).expect("mkdir store");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");
    fs::write(outside_dir.join("request.http"), b"SECRET-OUTSIDE-REQ").expect("write req");
    fs::write(outside_dir.join("response.http"), b"SECRET-OUTSIDE-RESP").expect("write resp");

    let tr = Traffic::open(&store_dir, TrafficOptions::new("")).expect("open");
    tr.close().expect("close before direct insert");

    {
        let conn = Connection::open(store_dir.join("_index/index.sqlite")).expect("open sqlite");
        conn.execute(
            "INSERT INTO exchanges(id, ts, host, method, url_template, url, status, content_type, req_len, resp_len, path) \
             VALUES ('trav-1', 1735689600, 'trav.test', 'GET', '/x', 'https://trav.test/x', 200, 'text/plain', 10, 10, '../outside')",
            [],
        )
        .expect("insert trav-1");
        conn.execute(
            "INSERT INTO exchanges(id, ts, host, method, url_template, url, status, content_type, req_len, resp_len, path) \
             VALUES ('trav-2', 1735689601, 'abs.test', 'GET', '/y', 'https://abs.test/y', 200, 'text/plain', 10, 10, '/etc/passwd')",
            [],
        )
        .expect("insert trav-2");
    }

    let tr2 = Traffic::open(&store_dir, TrafficOptions::new("")).expect("reopen");
    assert!(tr2.get("trav-1").is_err(), "get must reject ../outside");
    assert!(tr2.get("trav-2").is_err(), "get must reject /etc/passwd");

    let arch_dir = TempDir::new("p2-9-arch");
    assert!(
        tr2.export_hosts(&["trav.test".to_owned()], arch_dir.path())
            .is_err(),
        "export_hosts must reject ../outside"
    );
    assert!(
        tr2.export_hosts(&["abs.test".to_owned()], arch_dir.path())
            .is_err(),
        "export_hosts must reject /etc/passwd"
    );

    assert!(
        tr2.export_har(
            &PageQuery {
                host: "trav.test".to_owned(),
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            HarExportOptions::default(),
        )
        .is_err(),
        "export_har must reject ../outside"
    );
    assert!(
        tr2.export_har(
            &PageQuery {
                host: "abs.test".to_owned(),
                resp_min: -1,
                resp_max: -1,
                ..PageQuery::default()
            },
            HarExportOptions::default(),
        )
        .is_err(),
        "export_har must reject /etc/passwd"
    );

    tr2.close().expect("close tr2");
}

#[test]
fn record_raw_keeps_binary_bodies_and_returns_id() {
    let tmp = TempDir::new("record-raw");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("127.0.0.1:0")).expect("open traffic");
    let id = tr
        .record_raw(RawExchange {
            method: "POST".to_owned(),
            url: "https://grpc.test/pkg.Svc/Method".to_owned(),
            status: 200,
            request_headers: vec![("content-type".to_owned(), "application/grpc".to_owned())],
            request_body: vec![0x00, 0x80, 0xff],
            response_headers: vec![
                ("content-type".to_owned(), "application/grpc".to_owned()),
                ("grpc-status".to_owned(), "0".to_owned()),
            ],
            response_body: vec![0x00, 0x80, 0xff],
            ..RawExchange::default()
        })
        .expect("record_raw");
    let mut seen = 0;
    tr.read_evidence(std::slice::from_ref(&id), |mut ex| {
        assert_eq!(ex.id, id);
        let mut req = Vec::new();
        ex.request.read_to_end(&mut req)?;
        let mut resp = Vec::new();
        ex.response.read_to_end(&mut resp)?;
        assert_eq!(req, [0x00, 0x80, 0xff]);
        assert_eq!(resp, [0x00, 0x80, 0xff]);
        assert!(ex.resp_head.contains("grpc-status: 0"), "{}", ex.resp_head);
        seen += 1;
        Ok(())
    })
    .expect("read evidence");
    assert_eq!(seen, 1);
}

// ---------------------------------------------------------------- Intercept

/// Origin answering `path=<path> edit=<X-Edit header>`; `/host` answers `host=<Host header>`;
/// `/gz` answers gzip-encoded.
async fn spawn_echo_origin(tls: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = ln.local_addr().expect("origin addr");
    let acceptor = TlsAcceptor::from(make_localhost_tls());
    let svc = service_fn(|req: Request<Incoming>| async move {
        let path = req.uri().path().to_owned();
        let header = |name: &str| {
            req.headers()
                .get(name)
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .unwrap_or_default()
        };
        let edit = header("x-edit");
        let resp = if path == "/host" {
            let host = header("host");
            build_resp("text/plain", None, Bytes::from(format!("host={host}")))
        } else if path == "/gz" {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(b"plain-gz").expect("gzip");
            build_resp(
                "text/plain",
                Some("gzip"),
                Bytes::from(enc.finish().expect("gzip")),
            )
        } else {
            build_resp(
                "text/plain",
                None,
                Bytes::from(format!("path={path} edit={edit}")),
            )
        };
        Ok::<_, std::convert::Infallible>(resp)
    });
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let builder = hyper::server::conn::http1::Builder::new();
                if tls {
                    let Ok(s) = acc.accept(tcp).await else {
                        return;
                    };
                    let _ = builder.serve_connection(TokioIo::new(s), svc).await;
                } else {
                    let _ = builder.serve_connection(TokioIo::new(tcp), svc).await;
                }
            });
        }
    });
    (addr, task)
}

async fn wait_held(tr: &Traffic, n: usize) -> Vec<Arc<InterceptItem>> {
    timeout(TEST_TIMEOUT, async {
        loop {
            let items = tr.intercept().items();
            if items.len() == n {
                return items;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("held items")
}

async fn wait_held_response(tr: &Traffic) -> Vec<Arc<InterceptItem>> {
    timeout(TEST_TIMEOUT, async {
        loop {
            let items = tr.intercept().items();
            if items
                .first()
                .is_some_and(|i| i.phase == InterceptPhase::Response)
            {
                return items;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("held response")
}

fn tagged(tr: &Traffic, tag: &str) -> reqwest::Client {
    let proxy = tr
        .proxy_addr()
        .replacen("http://", &format!("http://sato-pace:{tag}@"), 1);
    client_via(tr, &proxy)
}

fn intercept_cfg(sources: &[&str], responses: bool, timeout_secs: u64) -> InterceptConfig {
    InterceptConfig {
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
        responses,
        websocket: false,
        timeout_secs,
    }
}

async fn body_of(h: tokio::task::JoinHandle<reqwest::Result<reqwest::Response>>) -> (u16, String) {
    let resp = timeout(TEST_TIMEOUT, h)
        .await
        .expect("request timeout")
        .expect("join")
        .expect("request ok");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("body"))
}

#[tokio::test]
async fn intercept_holds_selected_sources_edits_and_releases() {
    let tmp = TempDir::new("intercept");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let base = format!("http://{origin}");
    let mine = tagged(&tr, "t1-i2");
    let other = tagged(&tr, "t9-i9");
    let ic = Arc::clone(tr.intercept());

    // Held request of a selected source; a bad edit keeps it held, a good one is applied.
    ic.set_config(intercept_cfg(&["t1-i2"], false, 0));
    let req = tokio::spawn(mine.get(format!("{base}/orig")).send());
    let items = wait_held(&tr, 1).await;
    assert_eq!(items[0].tag, "t1-i2");
    assert_eq!(items[0].phase, InterceptPhase::Request);
    assert_eq!(items[0].method, "GET");
    assert_eq!(items[0].url, format!("{base}/orig"));
    assert!(items[0].deadline_at.is_none());
    let bad = InterceptEdit {
        url: Some("ftp://x/".to_owned()),
        ..InterceptEdit::default()
    };
    assert!(matches!(
        ic.forward(items[0].id, Some(bad)),
        Err(InterceptError::BadUrl(_))
    ));
    assert_eq!(ic.items().len(), 1, "a bad edit leaves the item held");
    let mut headers = items[0].headers.clone();
    headers.push(("X-Edit".to_owned(), "yés".to_owned()));
    let edit = InterceptEdit {
        url: Some(format!("{base}/edited")),
        headers: Some(headers),
        ..InterceptEdit::default()
    };
    ic.forward(items[0].id, Some(edit)).expect("forward");
    assert_eq!(
        body_of(req).await,
        (200, "path=/edited edit=yés".to_owned())
    );
    assert!(matches!(
        ic.forward(items[0].id, None),
        Err(InterceptError::NotFound)
    ));

    // Another source passes straight through.
    let (status, body) = body_of(tokio::spawn(other.get(format!("{base}/free")).send())).await;
    assert_eq!((status, body.as_str()), (200, "path=/free edit="));
    let tags: Vec<String> = ic.sources().into_iter().map(|s| s.tag).collect();
    assert!(tags.contains(&"t1-i2".to_owned()) && tags.contains(&"t9-i9".to_owned()));

    // Dropped request: the client gets an empty 502.
    let req = tokio::spawn(mine.get(format!("{base}/drop")).send());
    let items = wait_held(&tr, 1).await;
    ic.drop_item(items[0].id).expect("drop");
    assert_eq!(body_of(req).await, (502, String::new()));

    // Deselecting the source forwards its held items unchanged.
    let req = tokio::spawn(mine.get(format!("{base}/desel")).send());
    wait_held(&tr, 1).await;
    ic.set_config(InterceptConfig::default());
    assert_eq!(body_of(req).await, (200, "path=/desel edit=".to_owned()));
    assert!(ic.items().is_empty());

    // Timeout forwards unchanged.
    ic.set_config(intercept_cfg(&["t1-i2"], false, 1));
    let started = std::time::Instant::now();
    let req = tokio::spawn(mine.get(format!("{base}/slow")).send());
    let items = wait_held(&tr, 1).await;
    assert!(items[0].deadline_at.is_some());
    assert_eq!(body_of(req).await, (200, "path=/slow edit=".to_owned()));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert!(ic.items().is_empty());

    // Responses: decoded for editing, the edit reaches the client.
    ic.set_config(intercept_cfg(&["t1-i2"], true, 0));
    let req = tokio::spawn(mine.get(format!("{base}/gz")).send());
    let items = wait_held(&tr, 1).await;
    assert_eq!(items[0].phase, InterceptPhase::Request);
    ic.forward(items[0].id, None).expect("forward request");
    let items = wait_held_response(&tr).await;
    assert_eq!(items[0].status, 200);
    assert_eq!(items[0].body, "plain-gz");
    assert!(!items[0].body_base64);
    assert!(
        !items[0]
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
    );
    let edit = InterceptEdit {
        status: Some(404),
        body: Some("ZWRpdGVk".to_owned()),
        body_base64: true,
        ..InterceptEdit::default()
    };
    ic.forward(items[0].id, Some(edit))
        .expect("forward response");
    assert_eq!(body_of(req).await, (404, "edited".to_owned()));

    // A response forwarded unchanged keeps its encoded bytes.
    use std::io::Read as _;
    let req = tokio::spawn(mine.get(format!("{base}/gz")).send());
    let items = wait_held(&tr, 1).await;
    ic.forward(items[0].id, None).expect("forward request");
    let items = wait_held_response(&tr).await;
    assert_eq!(items[0].body, "plain-gz");
    ic.forward(items[0].id, None).expect("forward response");
    let resp = timeout(TEST_TIMEOUT, req)
        .await
        .expect("request timeout")
        .expect("join")
        .expect("request ok");
    assert_eq!(resp.headers()["content-encoding"], "gzip");
    let raw = resp.bytes().await.expect("body");
    let mut plain = String::new();
    flate2::read::GzDecoder::new(&raw[..])
        .read_to_string(&mut plain)
        .expect("gunzip");
    assert_eq!(plain, "plain-gz");

    ic.set_config(InterceptConfig::default());
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercept_tag_survives_connect_and_untagged_is_other() {
    let tmp = TempDir::new("intercept-connect");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(true).await;
    let url = format!("https://localhost:{}/tls", origin.port());
    let ic = Arc::clone(tr.intercept());

    ic.set_config(intercept_cfg(&["t1-i2"], false, 0));
    let req = tokio::spawn(tagged(&tr, "t1-i2").get(&url).send());
    let items = wait_held(&tr, 1).await;
    assert_eq!(items[0].tag, "t1-i2");
    assert_eq!(items[0].url, url);
    ic.forward(items[0].id, None).expect("forward");
    assert_eq!(body_of(req).await, (200, "path=/tls edit=".to_owned()));

    ic.set_config(intercept_cfg(&[""], false, 0));
    let req = tokio::spawn(proxy_client(&tr).get(&url).send());
    let items = wait_held(&tr, 1).await;
    assert_eq!(items[0].tag, "");
    ic.forward_all();
    assert_eq!(body_of(req).await, (200, "path=/tls edit=".to_owned()));

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercept_holds_the_response_of_one_request() {
    let tmp = TempDir::new("intercept-hold-response");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let base = format!("http://{origin}");
    let client = proxy_client(&tr);
    let ic = Arc::clone(tr.intercept());
    let hold = || kage_proxy::Hold {
        timeout_secs: 0,
        owners: BTreeSet::new(),
    };

    // Responses are not held, but A's is asked for; a config change keeps it held.
    ic.set_config(intercept_cfg(&[""], false, 0));
    let req = tokio::spawn(client.get(format!("{base}/a")).send());
    let items = wait_held(&tr, 1).await;
    ic.forward_and_hold_response(items[0].id, None, hold())
        .expect("forward and hold");
    let items = wait_held_response(&tr).await;
    assert_eq!(items[0].url, format!("{base}/a"));
    ic.set_config(intercept_cfg(&[""], false, 0));
    assert_eq!(
        ic.items().len(),
        1,
        "set_config must not release a forced hold"
    );
    ic.forward(items[0].id, None).expect("forward response");
    assert_eq!(body_of(req).await, (200, "path=/a edit=".to_owned()));

    // B is forwarded plainly: its response passes.
    let req = tokio::spawn(client.get(format!("{base}/b")).send());
    let items = wait_held(&tr, 1).await;
    ic.forward(items[0].id, None).expect("forward");
    assert_eq!(body_of(req).await, (200, "path=/b edit=".to_owned()));
    assert!(ic.items().is_empty());

    // Only a request can have its response held.
    ic.set_config(intercept_cfg(&[""], true, 0));
    let req = tokio::spawn(client.get(format!("{base}/c")).send());
    let items = wait_held(&tr, 1).await;
    ic.forward(items[0].id, None).expect("forward request");
    let items = wait_held_response(&tr).await;
    assert!(matches!(
        ic.forward_and_hold_response(items[0].id, None, hold()),
        Err(InterceptError::NotRequest)
    ));
    assert_eq!(ic.items().len(), 1, "a refused response stays held");
    ic.forward(items[0].id, None).expect("forward response");
    assert_eq!(body_of(req).await, (200, "path=/c edit=".to_owned()));

    // A mark whose only owner is gone holds nothing.
    ic.set_config(intercept_cfg(&[""], false, 0));
    let req = tokio::spawn(client.get(format!("{base}/d")).send());
    let items = wait_held(&tr, 1).await;
    let owned = kage_proxy::Hold {
        timeout_secs: 0,
        owners: BTreeSet::from(["s1".to_owned()]),
    };
    ic.disown("s2");
    ic.forward_and_hold_response(items[0].id, None, owned)
        .expect("forward and hold");
    ic.disown("s1");
    assert_eq!(body_of(req).await, (200, "path=/d edit=".to_owned()));

    ic.set_config(InterceptConfig::default());
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercept_drop_all_drops_every_item() {
    let tmp = TempDir::new("intercept-drop-all");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let client = proxy_client(&tr);
    let ic = Arc::clone(tr.intercept());

    ic.set_config(intercept_cfg(&[""], false, 0));
    let a = tokio::spawn(client.get(format!("http://{origin}/1")).send());
    let b = tokio::spawn(client.get(format!("http://{origin}/2")).send());
    wait_held(&tr, 2).await;
    assert_eq!(ic.drop_all(), 2);
    assert_eq!(body_of(a).await, (502, String::new()));
    assert_eq!(body_of(b).await, (502, String::new()));
    assert_eq!(ic.drop_all(), 0);

    ic.set_config(InterceptConfig::default());
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercept_prefix_source_selects_every_profile() {
    let tmp = TempDir::new("intercept-prefix");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let url = format!("http://{origin}/p");
    let ic = Arc::clone(tr.intercept());

    ic.set_config(intercept_cfg(&["", "profile-*"], false, 0));
    let req = tokio::spawn(tagged(&tr, "profile-desktop").get(&url).send());
    let items = wait_held(&tr, 1).await;
    assert_eq!(items[0].tag, "profile-desktop");
    ic.forward_all();
    assert_eq!(body_of(req).await.0, 200);

    let resp = tagged(&tr, "t1-i2").get(&url).send().await.expect("send");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        tr.intercept().items().is_empty(),
        "t1-i2 is not selected by profile-*, so nothing may be held"
    );
    assert!(
        ic.sources().iter().all(|s| s.tag != "profile-*"),
        "a pattern must not be listed as a seen tag"
    );

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[test]
fn record_raw_sets_origin_tag_parent() {
    let tmp = TempDir::new("raw-meta");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let plain = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://meta.test/a".into(),
            ..RawExchange::default()
        })
        .expect("record plain");
    let id = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://meta.test/b".into(),
            origin: "repeater".into(),
            tag: "t1-i2".into(),
            parent_id: "X".into(),
            ..RawExchange::default()
        })
        .expect("record repeater");
    assert_ne!(plain, id);
    let (rows, total) = tr
        .page(
            &PageQuery {
                origin: "repeater".into(),
                ..PageQuery::default()
            },
            0,
            10,
        )
        .expect("page");
    assert_eq!(total, 1);
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].origin, "repeater");
    assert_eq!(rows[0].tag, "t1-i2");
    assert_eq!(rows[0].parent_id, "X");
    assert_eq!(tr.meta(&plain).expect("meta").origin, "api");
    tr.close().expect("close");
}

#[test]
fn subscribe_receives_event_after_commit() {
    let tmp = TempDir::new("events");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let mut rx = tr.subscribe();
    let id = tr
        .record_raw(RawExchange {
            method: "post".into(),
            url: "https://events.test/users/7?q=1".into(),
            status: 201,
            tag: "t3-planner".into(),
            ..RawExchange::default()
        })
        .expect("record");
    let ev = rx.try_recv().expect("event");
    assert_eq!(ev.id, id);
    assert_eq!(ev.method, "POST");
    assert_eq!(ev.status, 201);
    assert_eq!(ev.host, "events.test");
    assert_eq!(ev.url_template, "/users/{id}");
    assert_eq!(ev.tag, "t3-planner");
    assert_eq!(ev.origin, "api");
    tr.close().expect("close");
}

#[test]
fn zstd_blob_roundtrip_and_legacy_bin() {
    use sha2::{Digest, Sha256};

    let tmp = TempDir::new("zstd-blob");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let body: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
    let id = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://zstd.test/big".into(),
            response_headers: vec![("content-type".into(), "application/octet-stream".into())],
            response_body: body.clone(),
            ..RawExchange::default()
        })
        .expect("record");
    let hash = hex::encode(Sha256::digest(&body));
    let bucket = tmp.path().join("_blobs/sha256").join(&hash[..2]);
    assert!(
        bucket.join(format!("{hash}.zst")).exists(),
        "blob stored as .zst"
    );
    assert!(!bucket.join(format!("{hash}.bin")).exists());
    assert!(tr.exchange_exists(&id).expect("exists"));

    let (mut r, size) = tr.blob(&hash).expect("blob");
    assert_eq!(size, body.len() as i64);
    let mut all = Vec::new();
    std::io::Read::read_to_end(&mut r, &mut all).expect("read blob");
    assert_eq!(all, body);
    let (part, total) = tr.blob_range(&hash, 1000, 10).expect("range");
    assert_eq!(total, body.len() as i64);
    assert_eq!(part, &body[1000..1010]);

    // A blob written before compression (`.bin`) stays readable.
    let legacy = b"legacy plaintext blob".to_vec();
    let lhash = hex::encode(Sha256::digest(&legacy));
    let lbucket = tmp.path().join("_blobs/sha256").join(&lhash[..2]);
    fs::create_dir_all(&lbucket).expect("mkdir");
    fs::write(lbucket.join(format!("{lhash}.bin")), &legacy).expect("write legacy");
    let (part, total) = tr.blob_range(&lhash, 7, 9).expect("legacy range");
    assert_eq!(total, legacy.len() as i64);
    assert_eq!(part, b"plaintext");
    tr.close().expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_behind_flush_visible() {
    let tmp = TempDir::new("write-behind");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let origin_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_ln.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|_req: Request<Incoming>| async move {
                            Ok::<_, std::convert::Infallible>(build_resp(
                                "text/plain",
                                None,
                                Bytes::from_static(b"ok"),
                            ))
                        }),
                    )
                    .await;
            });
        }
    });

    let cli = proxy_client(&tr);
    for chunk in 0..10 {
        let reqs = (0..50).map(|i| {
            let cli = cli.clone();
            let url = format!("http://{origin_addr}/wb/{chunk}/{i}");
            async move {
                let resp = cli.get(url).send().await.expect("send");
                resp.bytes().await.expect("body")
            }
        });
        timeout(TEST_TIMEOUT, futures_util::future::join_all(reqs))
            .await
            .expect("batch timeout");
    }
    // Every response was returned before `count`, so every exchange was enqueued.
    assert_eq!(tr.count().expect("count"), 500);
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn replay_raw_mode_records_lineage() {
    let tmp = TempDir::new("replay-raw");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut chunk).await.expect("read");
            assert!(n > 0, "client closed before the head ended");
            buf.extend_from_slice(&chunk[..n]);
        }
        s.write_all(b"HTTP/1.1 201 Created\r\nX-Seen: yes\r\nContent-Length: 4\r\n\r\ndone")
            .await
            .expect("write");
        buf
    });
    let raw = format!(
        "GET /raw HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding : identity\r\n\r\n",
        addr.port()
    );
    let res = tr
        .replay(
            ReplayRequest {
                url: format!("http://{addr}/raw"),
                mode: ReplayMode::Raw,
                raw: Some(raw.clone().into_bytes()),
                parent_id: "parent-1".into(),
                tag: "t9-i1".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("replay");
    assert_eq!(server.await.expect("server"), raw.as_bytes());
    assert_eq!(res.status, 201);
    assert_eq!(res.mode_used, ReplayMode::Raw);
    assert_eq!(res.body, b"done");
    assert!(res.raw.starts_with("HTTP/1.1 201 Created\r\n"));
    assert!(!res.exchange_id.is_empty());
    let meta = tr.meta(&res.exchange_id).expect("meta");
    assert_eq!(meta.origin, "repeater");
    assert_eq!(meta.parent_id, "parent-1");
    assert_eq!(meta.tag, "t9-i1");
    let (req_txt, _) = tr.get(&res.exchange_id).expect("get");
    assert!(
        req_txt.contains("Transfer-Encoding : identity"),
        "{req_txt}"
    );
    tr.close().expect("close");
}

#[tokio::test]
async fn repeater_http3_raw_records_http3_head() {
    let tmp = TempDir::new("replay-h3");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .header("x-path", req.uri.path())
            .body(Bytes::from_static(b"h3 ok"))
            .expect("response")
    });
    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("https://127.0.0.1:{}/x", origin.port()),
                mode: ReplayMode::Raw,
                http_version: Some(ReplayHttp::Http3),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("replay");
    assert_eq!(res.status, 200);
    assert_eq!(res.http_version, ReplayHttp::Http3);
    assert!(res.raw.starts_with("HTTP/3 200\r\n"), "{}", res.raw);
    assert_eq!(res.body, b"h3 ok");
    let (req_txt, _) = tr.get(&res.exchange_id).expect("get");
    assert_eq!(req_txt.lines().next(), Some("GET /x HTTP/3"), "{req_txt}");

    let err = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("http://127.0.0.1:{}/x", origin.port()),
                mode: ReplayMode::Raw,
                http_version: Some(ReplayHttp::Http3),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("plain http");
    assert!(
        err.to_string().contains("HTTP/3 needs an https url"),
        "{err}"
    );

    let err = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("https://127.0.0.1:{}/x", origin.port()),
                mode: ReplayMode::Fingerprint,
                http_version: Some(ReplayHttp::Http3),
                profile: Some("no-such-browser".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("unknown profile");
    let want = if cfg!(feature = "browser-fingerprint") {
        "unknown browser profile \"no-such-browser\""
    } else {
        "browser profiles need the browser-fingerprint feature"
    };
    assert!(err.to_string().contains(want), "{err}");
    tr.close().expect("close");
}

/// Waits until `tr` has `n` exchanges (the recorder runs after the response).
async fn wait_exchanges(tr: &Traffic, n: i32) -> Vec<kage_proxy::ExchangeMeta> {
    for _ in 0..100 {
        tr.flush();
        let (rows, total) = tr.page(&PageQuery::default(), 0, 50).expect("page");
        if total >= n {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} exchanges recorded");
}

#[tokio::test]
async fn quic_reverse_records_http3_exchange() {
    let tmp = TempDir::new("quic-reverse");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("127.0.0.1:0")).expect("open");
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .body(Bytes::from(format!("origin {}", req.uri.path())))
            .expect("response")
    });
    let bound = tr
        .start_quic_reverse(kage_proxy::QuicReverseConfig {
            listen: "127.0.0.1:0".into(),
            target: format!("https://127.0.0.1:{}", origin.port()),
        })
        .await
        .expect("start");
    let bound: SocketAddr = bound.parse().expect("bound addr");
    let ep = kage_quic::quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("ep");
    let conn = kage_quic::testing::connect(&ep, bound, "127.0.0.1", &[b"h3"])
        .await
        .expect("handshake with the reverse listener");
    let (status, body) = kage_quic::testing::h3_get(
        conn.clone(),
        &format!("https://127.0.0.1:{}/x", origin.port()),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "origin /x");
    let rows = wait_exchanges(&tr, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (req_txt, _) = tr.get(&rows[0].id).expect("get");
    assert!(
        req_txt
            .lines()
            .next()
            .is_some_and(|l| l.ends_with(" HTTP/3")),
        "{req_txt}"
    );
    conn.close(0u32.into(), b"");
    tr.close().expect("close");
}

#[tokio::test]
async fn socks5_udp_quic_is_intercepted_as_http3() {
    let tmp = TempDir::new("socks5-udp-quic");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("127.0.0.1:0")).expect("open");
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .body(Bytes::from(format!("socks {}", req.uri.path())))
            .expect("response")
    });
    let SocketAddr::V4(origin_v4) = origin else {
        panic!("origin is IPv4")
    };
    let s5_addr = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            enable_udp: true,
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");
    let mut ctrl = TcpStream::connect(&s5_addr).await.expect("connect socks5");
    ctrl.write_all(&[5, 1, 0]).await.expect("greet");
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.expect("greet resp");
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp assoc");
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.expect("assoc rep");
    assert_eq!(rep[1], 0);
    let relay_sa = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([rep[8], rep[9]]),
    ));

    // A QUIC client whose datagrams travel inside SOCKS5 UDP headers.
    let udp = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind client udp"),
    );
    let local = udp.local_addr().expect("client addr");
    let out = Arc::clone(&udp);
    let (ep, inbound) = kage_quic::testing::virtual_client(
        local,
        Arc::new(move |_, b| {
            let pkt = build_socks5_udp_packet(*origin_v4.ip(), origin_v4.port(), &b).expect("pkt");
            let _ = out.try_send_to(&pkt, relay_sa);
        }),
    );
    let recv = Arc::clone(&udp);
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, _)) = recv.recv_from(&mut buf).await {
            if let Ok((_, _, _, payload)) = parse_socks5_udp_header(&buf[..n]) {
                let _ = inbound.send((origin, Bytes::copy_from_slice(payload)));
            }
        }
    });
    let conn = timeout(
        TEST_TIMEOUT,
        kage_quic::testing::connect(&ep, origin, "127.0.0.1", &[b"h3"]),
    )
    .await
    .expect("handshake in time")
    .expect("handshake through SOCKS5 UDP");
    let (status, body) = kage_quic::testing::h3_get(
        conn.clone(),
        &format!("https://127.0.0.1:{}/s", origin.port()),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "socks /s");
    let rows = wait_exchanges(&tr, 1).await;
    assert_eq!(
        rows[0].url,
        format!("https://127.0.0.1:{}/s", origin.port())
    );
    let (_, udp_total) = tr
        .list_raw_udp_datagrams(&RawUdpFilter::default())
        .expect("list udp");
    assert_eq!(
        udp_total, 0,
        "an intercepted flow records exchanges, not datagrams"
    );
    conn.close(0u32.into(), b"");
    reader.abort();
    drop(ctrl);
    tr.close().expect("close");
}

/// Needs root (CAP_NET_ADMIN) and this TPROXY setup, applied before the run:
///
/// ```text
/// ip rule add fwmark 0x1 lookup 100
/// ip route add local 0.0.0.0/0 dev lo table 100
/// iptables -t mangle -A PREROUTING -i lo -p udp -m mark --mark 0x1 \
///     -j TPROXY --on-ip 127.0.0.1 --on-port 1082 --tproxy-mark 0x1/0x1
/// ```
///
/// The test client marks its socket (`SO_MARK` 1), so only its datagrams are diverted.
#[cfg(target_os = "linux")]
#[ignore = "needs root and the TPROXY rules in the doc comment"]
#[tokio::test]
async fn transparent_udp_intercepts_quic() {
    use std::os::fd::AsRawFd as _;

    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, SockaddrIn, bind, setsockopt, socket, sockopt,
    };

    let tmp = TempDir::new("transparent-udp");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("127.0.0.1:0")).expect("open");
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::builder()
            .status(200)
            .body(Bytes::from(format!("tproxy {}", req.uri.path())))
            .expect("response")
    });
    let SocketAddr::V4(origin_v4) = origin else {
        panic!("origin is IPv4")
    };
    // The client targets an address nobody serves; the gate sends the flow to the origin.
    let target = SocketAddrV4::new(Ipv4Addr::new(10, 99, 99, 1), 443);
    let resolver: Udp4ResolverFn = Arc::new(move |_cancel: CancellationToken, _addr: String| {
        Box::pin(async move { Ok(origin_v4) })
    });
    tr.start_transparent_udp(kage_proxy::TransparentUdpConfig {
        addr: "127.0.0.1:1082".into(),
        dial_context_udp: Some(resolver),
        ..kage_proxy::TransparentUdpConfig::default()
    })
    .await
    .expect("start transparent udp");

    let fd = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("socket");
    setsockopt(&fd, sockopt::Mark, &1).expect("SO_MARK");
    bind(
        fd.as_raw_fd(),
        &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
    )
    .expect("bind");
    let std_sock = std::net::UdpSocket::from(fd);
    std_sock.set_nonblocking(true).expect("nonblocking");
    let ep = kage_quic::quinn::Endpoint::new(
        kage_quic::quinn::EndpointConfig::default(),
        None,
        std_sock,
        Arc::new(kage_quic::quinn::TokioRuntime),
    )
    .expect("endpoint");
    let conn = timeout(
        TEST_TIMEOUT,
        kage_quic::testing::connect(&ep, SocketAddr::V4(target), "localhost", &[b"h3"]),
    )
    .await
    .expect("handshake in time")
    .expect("handshake through TPROXY");
    let (status, body) = kage_quic::testing::h3_get(conn.clone(), "https://localhost/t").await;
    assert_eq!(status, 200);
    assert_eq!(body, "tproxy /t");
    let rows = wait_exchanges(&tr, 1).await;
    assert_eq!(rows[0].url, "https://localhost/t");
    conn.close(0u32.into(), b"");
    tr.close().expect("close");
}

#[tokio::test]
async fn replay_fingerprint_unavailable_errors() {
    let tmp = TempDir::new("replay-fp");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let err = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: "https://fp.test/".into(),
                mode: ReplayMode::Fingerprint,
                parent_id: "missing".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("no fingerprint");
    assert!(
        matches!(&err, ReplayError::FingerprintUnavailable { exchange_id } if exchange_id == "missing"),
        "{err}"
    );
    tr.close().expect("close");
}

#[test]
fn sitemap_builds_tree() {
    let tmp = TempDir::new("sitemap");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    for (method, url) in [
        ("GET", "https://h/users/1?x=1"),
        ("GET", "https://h/users/2?y=2"),
        ("POST", "https://h/users/2"),
    ] {
        tr.record_raw(RawExchange {
            method: method.into(),
            url: url.into(),
            ..RawExchange::default()
        })
        .expect("record");
    }
    tr.record_raw(RawExchange {
        method: "GET".into(),
        url: "https://h/users/3?fuzz=1".into(),
        origin: "intruder".into(),
        ..RawExchange::default()
    })
    .expect("record intruder");
    let map = tr
        .sitemap(&SiteMapQuery {
            hosts: vec!["h".into()],
            ..SiteMapQuery::default()
        })
        .expect("sitemap");
    assert!(!map.truncated);
    let keys: Vec<&str> = map.nodes.iter().map(|n| n.key.as_str()).collect();
    assert_eq!(keys, ["h", "h/users/", "h/users/{id}"]);
    let ep = &map.nodes[2];
    assert_eq!(ep.kind, "endpoint");
    assert_eq!(ep.parent, "h/users/");
    assert_eq!(ep.path, "/users/{id}");
    assert_eq!(ep.methods, ["GET", "POST"]);
    assert_eq!(ep.params, ["x", "y"]);
    assert_eq!(ep.count, 3, "intruder rows stay out of the map");
    assert_eq!(map.nodes[0].count, 3);
    assert_eq!(map.nodes[1].count, 3);
    assert_eq!(map.nodes[1].parent, "h");
    let none = tr
        .sitemap(&SiteMapQuery {
            match_none: true,
            ..SiteMapQuery::default()
        })
        .expect("empty");
    assert!(none.nodes.is_empty());
    tr.close().expect("close");
}

#[test]
fn tag_prefix_selects_one_source() {
    let tmp = TempDir::new("sitemap-tag");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    for (url, tag) in [
        ("https://a/1", "t1-i5"),
        ("https://b/1", "t1-browser"),
        ("https://c/1", "t12-i5"),
        ("https://d/1", ""),
    ] {
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: url.into(),
            tag: tag.into(),
            ..RawExchange::default()
        })
        .expect("record");
    }
    let map = tr
        .sitemap(&SiteMapQuery {
            tag_prefix: "t1-".into(),
            ..SiteMapQuery::default()
        })
        .expect("sitemap");
    let hosts: Vec<&str> = map
        .nodes
        .iter()
        .filter(|n| n.kind == "host")
        .map(|n| n.key.as_str())
        .collect();
    assert_eq!(hosts, ["a", "b"], "t12 and untagged rows stay out");
    assert_eq!(tr.sitemap_hosts("t1-").expect("hosts"), ["a", "b"]);
    let (_, total) = tr
        .page(
            &PageQuery {
                tag_prefix: "t1-".into(),
                ..PageQuery::default()
            },
            0,
            50,
        )
        .expect("page");
    assert_eq!(total, 2);
    tr.close().expect("close");
}

/// `any_of` and `untagged` select the same senders and hosts of exchanges, their map, streams and
/// raw captures.
#[test]
fn senders_or_hosts_select_everything_recorded() {
    let tmp = TempDir::new("tags-or-hosts");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let now = Some(std::time::SystemTime::now());
    let mut sent = Vec::new();
    for (host, tag) in [
        ("Shared", "t1-i5"),
        ("shared", "t2-i6"),
        ("shared", "t12-i7"),
        ("shared", ""),
        ("other", "t1-i5"),
        ("other", "t2-i6"),
        ("other", ""),
    ] {
        let name = format!("{host} {tag}").to_lowercase();
        let id = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: format!("https://{host}/events"),
                status: 200,
                tag: tag.into(),
                response_headers: vec![("Content-Type".into(), "text/event-stream".into())],
                response_body: b"data: hi\n\n".to_vec(),
                ..RawExchange::default()
            })
            .expect("record");
        let tcp = tr
            .record_raw_tcp_stream(
                RawTcpCapture {
                    tag: tag.into(),
                    host: host.into(),
                    port: 25,
                    started_at: now,
                    ended_at: now,
                    ..RawTcpCapture::default()
                },
                64,
            )
            .expect("record tcp");
        let udp = tr
            .record_raw_udp_datagram(
                RawUdpCapture {
                    tag: tag.into(),
                    host: host.into(),
                    direction: "c2s".into(),
                    timestamp: now,
                    ..RawUdpCapture::default()
                },
                64,
            )
            .expect("record udp");
        sent.extend([(id, name.clone()), (tcp, name.clone()), (udp, name)]);
    }
    let names = |ids: Vec<String>| {
        let mut out: Vec<&str> = ids
            .iter()
            .map(|id| {
                let found = sent.iter().find(|(known, _)| known == id);
                found.expect("a recorded id").1.as_str()
            })
            .collect();
        out.sort_unstable();
        out.join(", ")
    };
    let lists = |values: [&[&str]; 3]| {
        let [tag_prefixes, hosts, not_tag_prefixes] =
            values.map(|v| v.iter().map(|&s| s.to_owned()).collect());
        Some(TagsOrHosts {
            tag_prefixes,
            hosts,
            not_tag_prefixes,
        })
    };
    let t1_t2: &[&str] = &["t1-", "t2-"];
    for (any_of, untagged, tag_prefix, want) in [
        // Its own requests anywhere, and those to its host but for another sender's.
        (
            lists([&["t1-"], &["SHARED"], &["t2-"]]),
            false,
            "",
            "other t1-i5, shared , shared t1-i5, shared t12-i7",
        ),
        (
            lists([t1_t2, &[], &[]]),
            false,
            "",
            "other t1-i5, other t2-i6, shared t1-i5, shared t2-i6",
        ),
        (
            lists([&[], &["shared"], t1_t2]),
            false,
            "",
            "shared , shared t12-i7",
        ),
        (lists([&[], &["gone"], &[]]), false, "", ""),
        (lists([&[], &[], &[]]), false, "", ""),
        (lists([&["t1-"], &["shared"], &[]]), true, "", "shared "),
        (
            lists([&["t1-"], &["shared"], &[]]),
            false,
            "t2-",
            "shared t2-i6",
        ),
        (None, true, "", "other , shared "),
        (None, false, "t1-", "other t1-i5, shared t1-i5"),
    ] {
        let label = format!("{any_of:?} {untagged} {tag_prefix}");
        let query = PageQuery {
            tag_prefix: tag_prefix.into(),
            untagged,
            any_of: any_of.clone(),
            ..PageQuery::default()
        };
        let (rows, total) = tr.page(&query, 0, 50).expect("page");
        assert_eq!(total as usize, rows.len(), "{label}");
        assert_eq!(
            names(rows.into_iter().map(|m| m.id).collect()),
            want,
            "{label}"
        );
        let (rows, _) = tr.list_rows(&query, None, 50).expect("rows");
        assert_eq!(
            names(rows.into_iter().map(|m| m.id).collect()),
            want,
            "{label}"
        );

        let map = tr
            .sitemap(&SiteMapQuery {
                tag_prefix: tag_prefix.into(),
                untagged,
                any_of: any_of.clone(),
                ..SiteMapQuery::default()
            })
            .expect("map");
        let count: i64 = map
            .nodes
            .iter()
            .filter(|n| n.kind == "host")
            .map(|n| n.count)
            .sum();
        assert_eq!(count, i64::from(total), "{label}");

        let (rows, _) = tr
            .websocket_page_of(
                &WsPageQuery {
                    kind: "sse",
                    url: "",
                    tag_prefix,
                    untagged,
                    any_of: any_of.as_ref(),
                },
                None,
                None,
                50,
            )
            .expect("streams");
        assert_eq!(
            names(rows.into_iter().map(|r| r.id).collect()),
            want,
            "{label}"
        );

        let (rows, n) = tr
            .list_raw_tcp_streams(&RawTcpFilter {
                tag_prefix: tag_prefix.into(),
                untagged,
                any_of: any_of.clone(),
                ..RawTcpFilter::default()
            })
            .expect("tcp");
        assert_eq!(n, total, "{label}");
        assert_eq!(
            names(rows.into_iter().map(|r| r.id).collect()),
            want,
            "{label}"
        );

        let (rows, n) = tr
            .list_raw_udp_datagrams(&RawUdpFilter {
                tag_prefix: tag_prefix.into(),
                untagged,
                any_of,
                ..RawUdpFilter::default()
            })
            .expect("udp");
        assert_eq!(n, total, "{label}");
        assert_eq!(
            names(rows.into_iter().map(|r| r.id).collect()),
            want,
            "{label}"
        );
    }
    // An exact tag is not the start of a longer one.
    let (rows, _) = tr
        .list_raw_tcp_streams(&RawTcpFilter {
            tag: "t1-i".into(),
            ..RawTcpFilter::default()
        })
        .expect("tcp");
    assert!(rows.is_empty(), "{rows:?}");
    let (rows, _) = tr
        .list_raw_udp_datagrams(&RawUdpFilter {
            tag: "t1-i5".into(),
            host: "other".into(),
            ..RawUdpFilter::default()
        })
        .expect("udp");
    assert_eq!(
        names(rows.into_iter().map(|r| r.id).collect()),
        "other t1-i5"
    );
    tr.close().expect("close");
}

#[test]
fn page_filters_select_site_map_nodes() {
    let tmp = TempDir::new("sitemap-page");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    for (url, origin) in [
        ("https://h/users/1", ""),
        ("https://h/users/2", ""),
        ("https://h/users", ""),
        ("https://h/v1/users/9", ""),
        ("https://sub.h/users/5", ""),
        ("https://h/users/3", "intruder"),
    ] {
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: url.into(),
            origin: origin.into(),
            ..RawExchange::default()
        })
        .expect("record");
    }
    let total = |q: PageQuery| tr.page(&q, 0, 50).expect("page").1;
    assert_eq!(
        total(PageQuery {
            host_exact: "h".into(),
            exclude_probes: true,
            ..PageQuery::default()
        }),
        4,
        "exact host leaves out sub.h and the intruder probe"
    );
    assert_eq!(
        total(PageQuery {
            host_exact: "h".into(),
            template: "/users/{id}".into(),
            exclude_probes: true,
            ..PageQuery::default()
        }),
        2
    );
    assert_eq!(
        total(PageQuery {
            host_exact: "h".into(),
            template: "/users/{id}".into(),
            ..PageQuery::default()
        }),
        3
    );
    assert_eq!(
        total(PageQuery {
            host_exact: "h".into(),
            template_prefix: "/users/".into(),
            exclude_probes: true,
            ..PageQuery::default()
        }),
        2,
        "prefix leaves out /users and /v1/users/{{id}}"
    );
    assert_eq!(
        total(PageQuery {
            host_exact: "h".into(),
            template: "/users".into(),
            ..PageQuery::default()
        }),
        1
    );
    tr.close().expect("close");
}

#[test]
fn scan_view_decodes_and_finds_probe_carriers() {
    let tmp = TempDir::new("scan-view");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"AKIAABCDEFGHIJKLMNOP").expect("gzip");
    let id = tr
        .record_raw(RawExchange {
            method: "POST".into(),
            url: "https://scan.test/cb?u=abc123corr.oast.test".into(),
            request_body: b"x=abc123corr".to_vec(),
            response_headers: vec![
                ("content-type".into(), "text/plain".into()),
                ("content-encoding".into(), "gzip".into()),
            ],
            response_body: gz.finish().expect("gzip"),
            ..RawExchange::default()
        })
        .expect("record");
    let view = tr
        .scan_view(&id, 1 << 20)
        .expect("scan view")
        .expect("exists");
    assert_eq!(view.resp_body, b"AKIAABCDEFGHIJKLMNOP");
    assert_eq!(view.method, "POST");
    assert_eq!(view.req_body, b"x=abc123corr");
    assert!(tr.scan_view("missing", 10).expect("missing").is_none());
    let hits = tr
        .find_exchanges_containing("abc123corr", 20)
        .expect("find");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, id);
    assert!(
        tr.find_exchanges_containing("not-there-zz", 20)
            .expect("find")
            .is_empty()
    );
    tr.close().expect("close");
}

#[tokio::test]
async fn persona_after_edit_wins() {
    use kage_session::{Persona, PersonaState};

    let tmp = TempDir::new("persona-edit");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|req: Request<Incoming>| async move {
                            let h = |n: &str| {
                                req.headers()
                                    .get(n)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("-")
                                    .to_owned()
                            };
                            let body =
                                format!("cookie={} auth={}", h("cookie"), h("authorization"));
                            Ok::<_, std::convert::Infallible>(build_resp(
                                "text/plain",
                                None,
                                Bytes::from(body),
                            ))
                        }),
                    )
                    .await;
            });
        }
    });
    tr.sessions().upsert(Persona {
        key: "t1/user".into(),
        state: PersonaState {
            headers: vec![
                ("Authorization".into(), "Bearer A".into()),
                ("Cookie".into(), "sid=persona".into()),
            ],
            cookies: Vec::new(),
            ..PersonaState::default()
        },
        ..Persona::default()
    });
    let edit: kage_proxy::RawEdit = Arc::new(|b: &[u8]| {
        let text = String::from_utf8_lossy(b);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut out: Vec<&str> = head
            .split("\r\n")
            .filter(|l| {
                let n = l.split(':').next().unwrap_or_default().to_ascii_lowercase();
                n != "cookie" && n != "authorization"
            })
            .collect();
        out.push("Cookie: probe=1");
        Ok(format!("{}\r\n\r\n{body}", out.join("\r\n")).into_bytes())
    });
    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("http://{addr}/echo"),
                mode: ReplayMode::Raw,
                raw: Some(format!("GET /echo HTTP/1.1\r\nHost: {addr}\r\n\r\n").into_bytes()),
                persona: Some("t1/user".into()),
                after_persona: Some(edit),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("replay");
    assert_eq!(
        String::from_utf8_lossy(&res.body),
        "cookie=probe=1 auth=-",
        "{}",
        res.raw
    );
    tr.close().expect("close");
}

/// Regression: a test of the `Host` header lost the persona's session, for its cookies followed
/// that header instead of the connection.
#[tokio::test]
async fn a_persona_goes_where_the_connection_goes() {
    use kage_session::{Persona, PersonaState, SessionCookie};

    let tmp = TempDir::new("persona-host");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    let (tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = ln.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(tcp.read_u8().await.expect("a head"));
            }
            tx.send(String::from_utf8(head).expect("text"))
                .expect("sent");
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            tcp.write_all(answer).await.expect("answer");
        }
    });
    let cookie = |value: &str, domain: &str| SessionCookie {
        name: "sid".into(),
        value: value.into(),
        domain: domain.into(),
        host_only: true,
        path: "/".into(),
        secure: false,
        expires: None,
    };
    tr.sessions().upsert(Persona {
        key: "t1/user".into(),
        state: PersonaState {
            cookies: vec![cookie("here", "127.0.0.1"), cookie("bank", "bank.test")],
            ..PersonaState::default()
        },
        ..Persona::default()
    });
    let request = |raw: Option<&str>, headers: Vec<ReplayHeader>| ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/me"),
        headers,
        raw: raw.map(|raw| raw.as_bytes().to_vec()),
        mode: ReplayMode::Raw,
        persona: Some("t1/user".into()),
        ..Default::default()
    };
    let host = ReplayHeader {
        name: "Host".into(),
        value: "bank.test".into(),
    };
    for req in [
        request(
            Some("GET /me HTTP/1.1\r\nHost: bank.test\r\n\r\n"),
            Vec::new(),
        ),
        request(None, vec![host]),
    ] {
        let res = tr.replay(req, None).await.expect("replay");
        assert_eq!(res.status, 200);
        let head = heads.recv().await.expect("a request");
        assert_eq!(
            head,
            "GET /me HTTP/1.1\r\nHost: bank.test\r\nCookie: sid=here\r\n\r\n"
        );
    }
    server.abort();
    tr.close().expect("close");
}

/// Regression: every denial of a test signed the persona in once more, and a sign-in that had to
/// wait for something cost the answer the target had given at once.
#[tokio::test]
async fn a_persona_rests_after_a_sign_in_and_a_slow_one_costs_no_answer() {
    use kage_session::{ExtractFrom, ExtractTo, Extraction, Persona, RefreshMacro};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new("persona-rest");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    let logins = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&logins);
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let seen = Arc::clone(&seen);
            let answer = service_fn(move |req: Request<Incoming>| {
                let seen = Arc::clone(&seen);
                async move {
                    let login = req.uri().path() == "/login";
                    seen.fetch_add(usize::from(login), Ordering::SeqCst);
                    let mut resp = build_resp(
                        "application/json",
                        None,
                        Bytes::from_static(br#"{"t":"B"}"#),
                    );
                    if !login {
                        *resp.status_mut() = http::StatusCode::UNAUTHORIZED;
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), answer)
                    .await;
            });
        }
    });
    let login = tr
        .record_raw(RawExchange {
            method: "POST".into(),
            url: format!("http://{addr}/login"),
            request_body: br#"{"user":"a"}"#.to_vec(),
            ..RawExchange::default()
        })
        .expect("record login");
    for key in ["t1/user", "t1/slow"] {
        tr.sessions().upsert(Persona {
            key: key.into(),
            refresh: Some(RefreshMacro {
                exchange_id: login.clone(),
                extract: vec![Extraction {
                    from: ExtractFrom::JsonPointer {
                        pointer: "/t".into(),
                    },
                    to: ExtractTo::Header {
                        name: "Authorization".into(),
                        template: "Bearer {}".into(),
                    },
                }],
                ..RefreshMacro::default()
            }),
            ..Persona::default()
        });
    }
    let resolve: kage_proxy::Resolve =
        Arc::new(move |_: String, _: u16| Box::pin(async move { Ok(vec![addr]) }));
    let open: kage_proxy::MacroGate = Arc::new(move |_: &reqwest::Url, _: &str| {
        let resolve = Arc::clone(&resolve);
        Box::pin(async move {
            Ok(kage_proxy::MacroAdmit {
                resolve: Some(resolve),
                wire_check: None,
                permit: None,
            })
        })
    });
    let request = |persona: &str, path: &str, gate: &kage_proxy::MacroGate| ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        mode: ReplayMode::Raw,
        persona: Some(persona.into()),
        macro_gate: Some(Arc::clone(gate)),
        ..Default::default()
    };

    for path in ["/admin/1", "/admin/2", "/admin/3"] {
        let res = tr.replay(request("t1/user", path, &open), None).await;
        assert_eq!(res.expect("replay").status, 401);
    }
    assert_eq!(logins.load(Ordering::SeqCst), 1, "one sign-in, not three");

    let busy: kage_proxy::MacroGate =
        Arc::new(|_: &reqwest::Url, _: &str| Box::pin(std::future::pending()));
    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    let res = tr
        .replay(request("t1/slow", "/admin/1", &busy), Some(until))
        .await;
    assert_eq!(res.expect("the target did answer").status, 401);
    server.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn replay_persona_refresh_retries_once() {
    use kage_session::{ExtractFrom, ExtractTo, Extraction, Persona, PersonaState, RefreshMacro};

    let tmp = TempDir::new("persona");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(|req: Request<Incoming>| async move {
                            let resp = if req.uri().path() == "/login" {
                                build_resp(
                                    "application/json",
                                    None,
                                    Bytes::from_static(br#"{"t":"B"}"#),
                                )
                            } else if req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                == Some("Bearer B")
                            {
                                build_resp("text/plain", None, Bytes::from_static(b"secret data"))
                            } else {
                                let mut r =
                                    build_resp("text/plain", None, Bytes::from_static(b"no"));
                                *r.status_mut() = http::StatusCode::UNAUTHORIZED;
                                r
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }),
                    )
                    .await;
            });
        }
    });
    let login = tr
        .record_raw(RawExchange {
            method: "POST".into(),
            url: format!("http://{addr}/login"),
            request_headers: vec![("Content-Type".into(), "application/json".into())],
            request_body: br#"{"user":"a"}"#.to_vec(),
            ..RawExchange::default()
        })
        .expect("record login");
    tr.sessions().upsert(Persona {
        key: "t1/admin".into(),
        state: PersonaState {
            headers: vec![("Authorization".into(), "Bearer A".into())],
            cookies: Vec::new(),
            ..PersonaState::default()
        },
        refresh: Some(RefreshMacro {
            exchange_id: login.clone(),
            extract: vec![Extraction {
                from: ExtractFrom::JsonPointer {
                    pointer: "/t".into(),
                },
                to: ExtractTo::Header {
                    name: "Authorization".into(),
                    template: "Bearer {}".into(),
                },
            }],
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    let resolve: kage_proxy::Resolve = Arc::new(|host: String, port: u16| {
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(Iterator::collect)
                .map_err(|e| e.to_string())
        })
    });
    let gate: kage_proxy::MacroGate = Arc::new(move |_: &reqwest::Url, _: &str| {
        let resolve = Arc::clone(&resolve);
        Box::pin(async move {
            Ok(kage_proxy::MacroAdmit {
                resolve: Some(resolve),
                wire_check: None,
                permit: None,
            })
        })
    });
    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("http://{addr}/data"),
                mode: ReplayMode::Raw,
                persona: Some("t1/admin".into()),
                macro_gate: Some(gate),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("replay");
    assert_eq!(res.status, 200, "{}", res.raw);
    assert_eq!(res.body, b"secret data");
    let (state, generation) = tr.sessions().snapshot("t1/admin").expect("persona");
    assert_eq!(generation, 1);
    assert_eq!(
        state.headers,
        [("Authorization".to_owned(), "Bearer B".to_owned())]
    );
    // The macro replay is recorded with its lineage.
    let (macros, _) = tr
        .page(
            &PageQuery {
                origin: "macro".into(),
                ..PageQuery::default()
            },
            0,
            10,
        )
        .expect("page");
    assert_eq!(macros.len(), 1);
    assert_eq!(macros[0].parent_id, login);
    server.abort();
    tr.close().expect("close");
}

/// A WireGuard device: boringtun session plus a UDP socket connected to the listener.
struct WgClient {
    tunn: boringtun::noise::Tunn,
    sock: UdpSocket,
}

const WG_CLIENT_IP: [u8; 4] = [10, 66, 0, 2];

impl WgClient {
    /// Encrypts one IP packet (a handshake initiation first, the packet queued behind it).
    async fn send(&mut self, packet: &[u8]) {
        let mut out = vec![0u8; packet.len() + 148];
        if let boringtun::noise::TunnResult::WriteToNetwork(b) =
            self.tunn.encapsulate(packet, &mut out)
        {
            self.sock.send(b).await.expect("wg send");
        }
    }

    /// The next decrypted IP packet; handshake replies and queued packets are flushed on the way.
    async fn recv(&mut self) -> Vec<u8> {
        use boringtun::noise::TunnResult;
        let mut rbuf = vec![0u8; 65_535];
        let mut out = vec![0u8; 65_535 + 32];
        timeout(TEST_TIMEOUT, async {
            loop {
                let n = self.sock.recv(&mut rbuf).await.expect("wg recv");
                match self.tunn.decapsulate(None, &rbuf[..n], &mut out) {
                    TunnResult::WriteToNetwork(b) => {
                        self.sock.send(b).await.expect("wg send");
                        while let TunnResult::WriteToNetwork(b) =
                            self.tunn.decapsulate(None, &[], &mut out)
                        {
                            self.sock.send(b).await.expect("wg send");
                        }
                    }
                    TunnResult::WriteToTunnelV4(p, _) => return p.to_vec(),
                    _ => {}
                }
            }
        })
        .await
        .expect("WireGuard reply in time")
    }

    /// The next UDP datagram from `from` to the client's `port`.
    async fn recv_udp(&mut self, from: SocketAddrV4, port: u16) -> Vec<u8> {
        loop {
            let p = self.recv().await;
            let sliced = etherparse::SlicedPacket::from_ip(&p).expect("parse IP");
            let (Some(etherparse::NetSlice::Ipv4(ip)), Some(etherparse::TransportSlice::Udp(udp))) =
                (&sliced.net, &sliced.transport)
            else {
                continue;
            };
            let src = SocketAddrV4::new(ip.header().source_addr(), udp.source_port());
            if src == from && udp.destination_port() == port {
                assert_eq!(ip.header().destination_addr(), Ipv4Addr::from(WG_CLIENT_IP));
                return udp.payload().to_vec();
            }
        }
    }

    async fn send_udp(&mut self, port: u16, dst: SocketAddrV4, payload: &[u8]) {
        let b = etherparse::PacketBuilder::ipv4(WG_CLIENT_IP, dst.ip().octets(), 64)
            .udp(port, dst.port());
        let mut pkt = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut pkt, payload).expect("build UDP packet");
        self.send(&pkt).await;
    }

    async fn send_tcp(
        &mut self,
        port: u16,
        dst: SocketAddrV4,
        seq: u32,
        flags: impl FnOnce(
            etherparse::PacketBuilderStep<etherparse::TcpHeader>,
        ) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
        payload: &[u8],
    ) {
        let b = flags(
            etherparse::PacketBuilder::ipv4(WG_CLIENT_IP, dst.ip().octets(), 64).tcp(
                port,
                dst.port(),
                seq,
                65535,
            ),
        );
        let mut pkt = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut pkt, payload).expect("build TCP packet");
        self.send(&pkt).await;
    }

    /// The next TCP segment from `from` to the client's `port`: (seq, syn, fin, payload).
    async fn recv_tcp(&mut self, from: SocketAddrV4, port: u16) -> (u32, bool, bool, Vec<u8>) {
        loop {
            let p = self.recv().await;
            let sliced = etherparse::SlicedPacket::from_ip(&p).expect("parse IP");
            let (Some(etherparse::NetSlice::Ipv4(ip)), Some(etherparse::TransportSlice::Tcp(tcp))) =
                (&sliced.net, &sliced.transport)
            else {
                continue;
            };
            let src = SocketAddrV4::new(ip.header().source_addr(), tcp.source_port());
            if src == from && tcp.destination_port() == port {
                return (
                    tcp.sequence_number(),
                    tcp.syn(),
                    tcp.fin(),
                    tcp.payload().to_vec(),
                );
            }
        }
    }

    /// Opens a TCP connection from `port` to `dst` by hand, sends `request` and returns what
    /// the server sent once it contains `until`; every data segment is acknowledged.
    async fn tcp_exchange(
        &mut self,
        port: u16,
        dst: SocketAddrV4,
        request: &[u8],
        until: &str,
    ) -> String {
        let iss = 1000u32;
        self.send_tcp(port, dst, iss, |b| b.syn(), &[]).await;
        let server_seq = loop {
            let (seq, syn, _, _) = self.recv_tcp(dst, port).await;
            if syn {
                break seq;
            }
        };
        let mut next = server_seq.wrapping_add(1);
        let seq = iss + 1;
        self.send_tcp(port, dst, seq, |b| b.ack(next), &[]).await;
        self.send_tcp(port, dst, seq, |b| b.psh().ack(next), request)
            .await;
        let seq = seq + request.len() as u32;
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains(until) {
            let (s, _, fin, payload) = self.recv_tcp(dst, port).await;
            if s == next {
                next = next.wrapping_add(payload.len() as u32);
                got.extend_from_slice(&payload);
                if fin {
                    next = next.wrapping_add(1);
                }
            }
            self.send_tcp(port, dst, seq, |b| b.ack(next), &[]).await;
        }
        String::from_utf8_lossy(&got).into_owned()
    }
}

fn wg_config_key(config: &str, field: &str) -> String {
    config
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .unwrap_or_else(|| panic!("{field} in client config:\n{config}"))
        .trim()
        .to_owned()
}

fn wg_secret(b64: &str) -> [u8; 32] {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("base64 key")
        .try_into()
        .expect("32-byte key")
}

#[tokio::test]
async fn wireguard_peer_tunnels_tcp_udp_and_dns() {
    let tmp = TempDir::new("wireguard");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;

    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP echo");
    let SocketAddr::V4(echo_addr) = echo.local_addr().expect("echo addr") else {
        unreachable!("bound to IPv4");
    };
    let echo_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    // Mock upstream DNS resolver that sets the QR response bit while echoing the query payload.
    let dns_up = UdpSocket::bind("127.0.0.1:0").await.expect("bind mock DNS");
    let SocketAddr::V4(dns_up_addr) = dns_up.local_addr().expect("dns addr") else {
        unreachable!("bound to IPv4");
    };
    let dns_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, from)) = dns_up.recv_from(&mut buf).await {
            if n >= 12 {
                buf[2] |= 0x80;
            }
            let _ = dns_up.send_to(&buf[..n], from).await;
        }
    });

    // Devices may not reach the host's loopback, so they talk to TEST-NET addresses the
    // test's dialers send to the local servers.
    let SocketAddr::V4(origin) = origin else {
        unreachable!("origin bound to IPv4");
    };
    let to_local = |addr: &str| -> String {
        let a: SocketAddrV4 = addr.parse().expect("ipv4 target");
        format!("127.0.0.1:{}", a.port())
    };
    let dial_context: DialFn = Arc::new(move |_cancel, _net, addr: String| {
        let local = to_local(&addr);
        Box::pin(async move {
            let s = TcpStream::connect(&local).await?;
            Ok(Box::new(s) as BoxConn)
        })
    });
    let dial_context_udp: Udp4ResolverFn = Arc::new(move |_cancel, addr: String| {
        Box::pin(async move { Ok(to_local(&addr).parse::<SocketAddrV4>().expect("local")) })
    });
    let udp_dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), echo_addr.port());
    let tcp_dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), origin.port());

    let peer = tr.add_wireguard_peer("phone-1").expect("add peer");
    assert_eq!(peer.address, Ipv4Addr::from(WG_CLIENT_IP));
    let bound = tr
        .start_wireguard(kage_proxy::WireGuardConfig {
            addr: "127.0.0.1:0".into(),
            dns_upstream: Some(SocketAddr::V4(dns_up_addr)),
            dial_context: Some(dial_context),
            dial_context_udp: Some(dial_context_udp),
            ..Default::default()
        })
        .await
        .expect("start WireGuard");
    assert_eq!(tr.wireguard_addr(), bound);

    let config = tr
        .wireguard_client_config("phone-1", &bound)
        .expect("client config");
    let client_secret = wg_secret(&wg_config_key(&config, "PrivateKey = "));
    let server_public = wg_secret(&wg_config_key(&config, "PublicKey = "));
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    sock.connect(&bound).await.expect("connect client");
    let mut wg = WgClient {
        tunn: boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from(client_secret),
            boringtun::x25519::PublicKey::from(server_public),
            None,
            None,
            1,
            None,
        ),
        sock,
    };

    // DNS to the tunnel address reaches the upstream resolver through DNS interception & recording.
    let dns = SocketAddrV4::new(Ipv4Addr::new(10, 66, 0, 1), 53);
    let dns_query: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 2, b'w', b'g', 4,
        b't', b'e', b's', b't', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    let mut expected_dns_reply = dns_query.to_vec();
    expected_dns_reply[2] |= 0x80;
    wg.send_udp(5353, dns, dns_query).await;
    assert_eq!(wg.recv_udp(dns, 5353).await, expected_dns_reply);

    // Other UDP is relayed to its destination.
    wg.send_udp(5354, udp_dst, b"udp-probe").await;
    assert_eq!(wg.recv_udp(udp_dst, 5354).await, b"udp-probe");

    // TCP goes through the MITM proxy and is tagged with the peer name.
    let req = format!("GET /wg HTTP/1.1\r\nHost: {tcp_dst}\r\nConnection: close\r\n\r\n");
    let resp = wg
        .tcp_exchange(40000, tcp_dst, req.as_bytes(), "path=/wg")
        .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let rows = wait_exchanges(&tr, 2).await;
    let http_row = rows
        .iter()
        .find(|r| r.url.contains("/wg"))
        .unwrap_or_else(|| panic!("missing /wg exchange in {rows:?}"));
    assert_eq!(http_row.tag, "phone-1");
    assert!(
        rows.iter().any(|r| r.url == "dns://wg.test/?type=A"),
        "expected recorded WireGuard DNS query in {rows:?}"
    );

    // The CA onboarding page answers inside the tunnel.
    let onboard = SocketAddrV4::new(Ipv4Addr::new(10, 66, 0, 1), 80);
    let resp = wg
        .tcp_exchange(
            40001,
            onboard,
            b"GET /ca.pem HTTP/1.1\r\nHost: 10.66.0.1\r\n\r\n",
            "-----END CERTIFICATE-----",
        )
        .await;
    assert!(resp.contains("-----BEGIN CERTIFICATE-----"), "{resp}");

    let status = tr.wireguard_status().expect("status");
    assert!(status.running);
    assert_eq!(status.peers.len(), 1);
    assert!(status.peers[0].rx_bytes > 0, "{:?}", status.peers[0]);
    assert!(status.peers[0].last_handshake_secs.is_some());

    // Stopping frees the port for a restart.
    assert!(tr.stop_wireguard().await);
    assert!(!tr.stop_wireguard().await);
    assert_eq!(tr.wireguard_addr(), "");
    let again = tr
        .start_wireguard(kage_proxy::WireGuardConfig {
            addr: bound.clone(),
            ..Default::default()
        })
        .await
        .expect("restart on the same port");
    assert_eq!(again, bound);

    dns_task.abort();
    echo_task.abort();
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// CONNECTs to `authority` through `proxy` and runs a TLS handshake trusting `roots` only.
async fn connect_tls_via(
    proxy: &str,
    authority: &str,
    roots: rustls::RootCertStore,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut tunnel = TcpStream::connect(proxy).await?;
    tunnel
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tunnel.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").expect("sni"),
            tunnel,
        )
        .await
}

#[tokio::test]
async fn pinned_client_falls_back_to_passthrough() {
    let tmp = TempDir::new("pinned-passthrough");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (server_cfg, origin_cert) = make_localhost_tls_with_cert();
    let acceptor = TlsAcceptor::from(server_cfg);
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = ln.local_addr().expect("origin addr").port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let _ = tls.write_all(b"hello").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(origin_cert.clone()).expect("add origin root");
    let proxy = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let authority = format!("localhost:{port}");

    let first = timeout(
        TEST_TIMEOUT,
        connect_tls_via(&proxy, &authority, roots.clone()),
    )
    .await
    .expect("first handshake timeout");
    assert!(
        first.is_err(),
        "the MITM certificate must fail a client pinning the origin"
    );

    // The proxy learns of the rejection after the client gave up; give it a moment.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut tls = timeout(TEST_TIMEOUT, connect_tls_via(&proxy, &authority, roots))
        .await
        .expect("second handshake timeout")
        .expect("second handshake is tunneled to the origin");
    let peer = tls.get_ref().1.peer_certificates().expect("peer certs")[0].clone();
    assert_eq!(
        peer, origin_cert,
        "the tunneled handshake presents the origin certificate"
    );
    let mut got = Vec::new();
    let _ = timeout(TEST_TIMEOUT, tls.read_to_end(&mut got)).await;
    assert_eq!(got, b"hello");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[test]
fn export_snippet_formats() {
    let tmp = TempDir::new("export-snippet");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let id = tr
        .record_raw(RawExchange {
            method: "POST".to_owned(),
            url: "https://t.test/a?x=1".to_owned(),
            status: 200,
            request_headers: vec![
                ("X-A".to_owned(), "it's".to_owned()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ],
            request_body: br#"{"k":"v"}"#.to_vec(),
            ..RawExchange::default()
        })
        .expect("record");

    let curl = tr
        .export_snippet(&id, SnippetFormat::Curl)
        .expect("curl")
        .expect("exists");
    assert!(curl.starts_with("curl "), "{curl}");
    assert!(curl.contains("-X POST 'https://t.test/a?x=1'"), "{curl}");
    assert!(curl.contains(r"-H 'X-A: it'\''s'"), "{curl}");
    assert!(curl.contains(r#"--data-raw '{"k":"v"}'"#), "{curl}");

    let http = tr
        .export_snippet(&id, SnippetFormat::Http)
        .expect("http")
        .expect("exists");
    assert!(http.starts_with("POST /a?x=1 HTTP/1.1\r\n"), "{http}");
    assert!(http.contains("Host: t.test\r\n"), "{http}");
    assert!(http.contains("Content-Length: 9\r\n"), "{http}");
    assert!(http.ends_with("\r\n\r\n{\"k\":\"v\"}"), "{http}");

    let py = tr
        .export_snippet(&id, SnippetFormat::Python)
        .expect("python")
        .expect("exists");
    assert!(py.contains("requests.request("), "{py}");
    assert!(py.contains(r#"data=b"{\"k\":\"v\"}""#), "{py}");

    assert!(
        tr.export_snippet("no-such-id", SnippetFormat::Curl)
            .expect("unknown id")
            .is_none()
    );
    tr.close().expect("close");
}

#[test]
fn import_spec_openapi_and_postman() {
    let tmp = TempDir::new("import-spec");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let openapi = r"
openapi: 3.0.0
info: {title: pets, version: '1'}
servers: [{url: https://api.test/v1}]
paths:
  /pets/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: limit, in: query, example: 5, schema: {type: integer}}
  /pets:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name: {type: string}
                tag: {type: string, enum: [cat]}
";
    let res = tr
        .import_spec(openapi.as_bytes(), SpecImportOptions::default())
        .expect("import openapi");
    assert_eq!(res.format, "openapi3");
    assert_eq!(res.imported, 2, "{res:?}");
    let heads: Vec<(String, String)> = res
        .ids
        .iter()
        .map(|id| tr.get(id).expect("get imported"))
        .collect();
    assert!(
        heads
            .iter()
            .any(|(req, _)| req.contains("GET /v1/pets/1?limit=5 HTTP/1.1")),
        "{heads:?}"
    );
    assert!(
        heads
            .iter()
            .any(|(req, _)| req.contains(r#"{"name":"string","tag":"cat"}"#)),
        "{heads:?}"
    );
    assert_eq!(tr.meta(&res.ids[0]).expect("meta").origin, "import");
    let again = tr
        .import_spec(openapi.as_bytes(), SpecImportOptions::default())
        .expect("import again");
    assert_eq!((again.imported, again.skipped), (0, 2));
    let map = tr.sitemap(&SiteMapQuery::default()).expect("sitemap");
    assert!(map.nodes.iter().any(|n| n.key == "api.test"), "{map:?}");

    let postman = r#"{
      "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
      "variable": [{"key": "user", "value": "bob"}],
      "item": [{"name": "login", "request": {
        "method": "POST", "url": "{{baseUrl}}/login",
        "body": {"mode": "raw", "raw": "{\"u\":\"{{user}}\"}", "options": {"raw": {"language": "json"}}}
      }}]
    }"#;
    let res = tr
        .import_spec(
            postman.as_bytes(),
            SpecImportOptions {
                base_url: "https://p.test".to_owned(),
                ..SpecImportOptions::default()
            },
        )
        .expect("import postman");
    assert_eq!(
        (res.format.as_str(), res.imported),
        ("postman", 1),
        "{res:?}"
    );
    let (req, _) = tr.get(&res.ids[0]).expect("get postman");
    assert!(req.contains("POST /login HTTP/1.1"), "{req}");
    assert!(req.contains(r#"{"u":"bob"}"#), "{req}");
    assert_eq!(
        tr.meta(&res.ids[0]).expect("meta").url,
        "https://p.test/login"
    );

    let other = TempDir::new("import-spec-scope");
    let tr2 = Traffic::open(other.path(), TrafficOptions::new("")).expect("open scoped");
    let res = tr2
        .import_spec(
            openapi.as_bytes(),
            SpecImportOptions {
                allowed_targets: Some(BTreeSet::from(["other.test:443".to_owned()])),
                ..SpecImportOptions::default()
            },
        )
        .expect("import scoped");
    assert_eq!(res.failed, 2);
    assert!(res.errors.iter().all(|e| e.reason == "host not allowed"));
    assert_eq!(
        kage_proxy::spec_targets(openapi.as_bytes(), &SpecImportOptions::default())
            .expect("targets"),
        vec!["api.test:443".to_owned()]
    );

    let no_server = "openapi: 3.0.0\npaths: {/a: {get: {}}}\n";
    assert!(matches!(
        tr2.import_spec(no_server.as_bytes(), SpecImportOptions::default()),
        Err(kage_proxy::Error::InvalidSpec(
            kage_proxy::SpecError::NoBaseUrl
        ))
    ));
    tr2.close().expect("close scoped");
    tr.close().expect("close");
}

/// The next frame of `ws` as text.
async fn ws_read_text<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    timeout(TEST_TIMEOUT, ws.next())
        .await
        .expect("ws read timeout")
        .expect("ws open")
        .expect("ws frame")
        .into_text()
        .expect("text")
        .to_string()
}

/// A plain `ws://` origin echoing every text message; returns its address.
async fn ws_echo_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use futures_util::{SinkExt, StreamExt};
    let ln = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws origin");
    let addr = ln.local_addr().expect("ws origin addr");
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() || msg.is_binary() {
                        if ws.send(msg).await.is_err() {
                            return;
                        }
                    } else if msg.is_close() {
                        return;
                    }
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn tamper_hook_rewrites_host_header_keeps_target() {
    let tmp = TempDir::new("hook-host");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let def = HookDef {
        id: 1,
        name: "rewrite-host".to_owned(),
        enabled: true,
        phase: "request".to_owned(),
        matchers: Matchers::default(),
        source: r#"fn on_request(req) { req.set_header("Host", "bar.example.org"); }"#.to_owned(),
        ..HookDef::default()
    };
    let (hs, errs) = compile_hooks(&[def], b"k");
    assert!(errs.is_empty(), "{errs:?}");
    tr.set_tamper_hooks(Some(Arc::new(hs)));

    for tls in [false, true] {
        let (origin, origin_task) = spawn_echo_origin(tls).await;
        let url = if tls {
            format!("https://localhost:{}/host", origin.port())
        } else {
            format!("http://127.0.0.1:{}/host", origin.port())
        };
        let resp = proxy_client(&tr).get(&url).send().await.expect("send");
        assert_eq!(resp.status(), 200, "{url}");
        assert_eq!(
            resp.text().await.expect("body"),
            "host=bar.example.org",
            "{url}: the edited Host reaches the original origin"
        );
        origin_task.abort();
    }

    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn ws_message_hooks_rewrite_and_drop() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = TempDir::new("ws-message-hooks");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = ws_echo_origin().await;
    let def = HookDef {
        id: 1,
        name: "ws".to_owned(),
        enabled: true,
        phase: "ws_message".to_owned(),
        matchers: Matchers {
            host: "127.0.0.1".to_owned(),
            ..Matchers::default()
        },
        source: r#"fn on_ws_message(req, msg) {
            if msg.direction != "c2s" { return; }
            if msg.body_text == "secret" { msg.drop(); return; }
            let t = msg.body_text; t.replace("ping", "pong"); msg.body_text = t;
        }"#
        .to_owned(),
        ..HookDef::default()
    };
    let (hs, errs) = compile_hooks(&[def], b"k");
    assert!(errs.is_empty(), "{errs:?}");
    tr.set_tamper_hooks(Some(Arc::new(hs)));

    let proxy = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let mut tunnel = TcpStream::connect(&proxy).await.expect("connect proxy");
    tunnel
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("write connect");
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tunnel.read(&mut chunk).await.expect("read connect");
        assert!(n > 0, "proxy closed the CONNECT");
        head.extend_from_slice(&chunk[..n]);
    }
    let (mut ws, _) = timeout(
        TEST_TIMEOUT,
        tokio_tungstenite::client_async(format!("ws://{origin}/chat"), tunnel),
    )
    .await
    .expect("ws handshake timeout")
    .expect("ws handshake");
    ws.send(WsMsg::Text("ping".into()))
        .await
        .expect("send ping");
    assert_eq!(ws_read_text(&mut ws).await, "pong");
    ws.send(WsMsg::Text("secret".into()))
        .await
        .expect("send secret");
    ws.send(WsMsg::Text("after".into()))
        .await
        .expect("send after");
    assert_eq!(
        ws_read_text(&mut ws).await,
        "after",
        "the dropped message never reached the origin"
    );
    let _ = ws.close(None).await;

    // The capture records what the server got, and the dropped message as dropped.
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    let payloads = loop {
        let (rows, _) = tr
            .page(
                &PageQuery {
                    resp_min: -1,
                    resp_max: -1,
                    ..PageQuery::default()
                },
                0,
                10,
            )
            .expect("page");
        let msgs = rows
            .iter()
            .find(|r| r.url.starts_with("ws://"))
            .map(|r| tr.stream_messages(&r.id, 0, 50).expect("stream messages").0)
            .unwrap_or_default();
        if msgs.len() >= 4 || tokio::time::Instant::now() > deadline {
            break msgs
                .into_iter()
                .map(|m| (m.payload, m.edited, m.dropped))
                .collect::<Vec<_>>();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let has = |p: &str, edited: bool, dropped: bool| {
        payloads
            .iter()
            .any(|m| *m == (p.to_owned(), edited, dropped))
    };
    assert!(has("pong", true, false), "{payloads:?}");
    assert!(has("secret", false, true), "{payloads:?}");
    assert!(!payloads.iter().any(|m| m.0 == "ping"), "{payloads:?}");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn ws_message_rules_run_before_hooks() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = TempDir::new("ws-message-rules");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = ws_echo_origin().await;
    let rules = Set::compile(
        &[RewriteRule {
            id: 7,
            name: "ws".to_owned(),
            enabled: true,
            phase: "ws_message".to_owned(),
            matchers: Matchers {
                direction: "c2s".to_owned(),
                ..Matchers::default()
            },
            actions: Some(vec![Action {
                typ: "replace_body".to_owned(),
                regex: "p.ng".to_owned(),
                value: "$rule".to_owned(),
                literal: true,
                ..Action::default()
            }]),
            ..RewriteRule::default()
        }],
        Options::default(),
    );
    assert!(rules.load_errors().is_empty(), "{:?}", rules.load_errors());
    tr.set_rewrite_rules(Some(Arc::new(rules)));
    let def = HookDef {
        id: 1,
        name: "ws".to_owned(),
        enabled: true,
        phase: "ws_message".to_owned(),
        source: r#"fn on_ws_message(req, msg) {
            if msg.direction != "c2s" { return; }
            let t = msg.body_text; t.replace("$rule", "hooked"); msg.body_text = t;
        }"#
        .to_owned(),
        ..HookDef::default()
    };
    let (hs, errs) = compile_hooks(&[def], b"k");
    assert!(errs.is_empty(), "{errs:?}");
    tr.set_tamper_hooks(Some(Arc::new(hs)));

    let proxy = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let mut tunnel = TcpStream::connect(&proxy).await.expect("connect proxy");
    tunnel
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("write connect");
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tunnel.read(&mut chunk).await.expect("read connect");
        assert!(n > 0, "proxy closed the CONNECT");
        head.extend_from_slice(&chunk[..n]);
    }
    let (mut ws, _) = timeout(
        TEST_TIMEOUT,
        tokio_tungstenite::client_async(format!("ws://{origin}/chat"), tunnel),
    )
    .await
    .expect("ws handshake timeout")
    .expect("ws handshake");
    ws.send(WsMsg::Text("p.ng ping".into()))
        .await
        .expect("send");
    assert_eq!(
        ws_read_text(&mut ws).await,
        "hooked ping",
        "the literal rule rewrote the message, then the hook rewrote the rule's output"
    );
    let _ = ws.close(None).await;

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn ws_intercept_holds_edits_drops_and_injects() {
    use futures_util::SinkExt;
    use kage_proxy::{InterceptEdit, InterceptPhase};
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = TempDir::new("ws-intercept");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = ws_echo_origin().await;
    tr.intercept().set_config(InterceptConfig {
        sources: [String::new()].into_iter().collect(),
        responses: false,
        websocket: true,
        timeout_secs: 30,
    });

    let proxy = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let mut tunnel = TcpStream::connect(&proxy).await.expect("connect proxy");
    tunnel
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("write connect");
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tunnel.read(&mut chunk).await.expect("read connect");
        assert!(n > 0, "proxy closed the CONNECT");
        head.extend_from_slice(&chunk[..n]);
    }
    let (mut ws, _) = timeout(
        TEST_TIMEOUT,
        tokio_tungstenite::client_async(format!("ws://{origin}/chat"), tunnel),
    )
    .await
    .expect("ws handshake timeout")
    .expect("ws handshake");
    let body_edit = |b: &str| InterceptEdit {
        body: Some(b.to_owned()),
        ..InterceptEdit::default()
    };

    // A client message is held, edited, echoed, and the echo is held too.
    ws.send(WsMsg::Text("hello".into())).await.expect("send");
    let held = wait_held(&tr, 1).await;
    assert_eq!(held[0].phase, InterceptPhase::Ws);
    assert_eq!(
        (held[0].direction.as_str(), held[0].body.as_str()),
        ("c2s", "hello")
    );
    assert!(held[0].url.starts_with("ws://"), "{}", held[0].url);
    let no_method = InterceptEdit {
        method: Some("POST".to_owned()),
        ..InterceptEdit::default()
    };
    assert!(
        tr.intercept().forward(held[0].id, Some(no_method)).is_err(),
        "ws takes body edits only"
    );
    tr.intercept()
        .forward(held[0].id, Some(body_edit("HELLO")))
        .expect("forward edited");
    let echo = wait_held(&tr, 1).await;
    assert_eq!(
        (echo[0].direction.as_str(), echo[0].body.as_str()),
        ("s2c", "HELLO")
    );
    tr.intercept()
        .forward(echo[0].id, None)
        .expect("forward echo");
    assert_eq!(ws_read_text(&mut ws).await, "HELLO");

    // A dropped message never reaches the origin.
    ws.send(WsMsg::Text("drop-me".into())).await.expect("send");
    let held = wait_held(&tr, 1).await;
    tr.intercept().drop_item(held[0].id).expect("drop");
    ws.send(WsMsg::Text("next".into())).await.expect("send");
    let held = wait_held(&tr, 1).await;
    assert_eq!(held[0].body, "next");
    tr.intercept().forward_all();
    let echo = wait_held(&tr, 1).await;
    tr.intercept()
        .forward(echo[0].id, None)
        .expect("forward echo");
    assert_eq!(ws_read_text(&mut ws).await, "next");

    // Injection: listed by exchange id, sent to either peer, never held itself.
    let live = tr.websockets();
    assert_eq!(live.len(), 1, "{live:?}");
    assert!(live[0].live);
    let id = live[0].exchange_id.clone();
    tr.ws_send(&id, false, false, b"to-client".to_vec())
        .expect("inject to client");
    assert_eq!(ws_read_text(&mut ws).await, "to-client");
    tr.ws_send(&id, true, false, b"to-server".to_vec())
        .expect("inject to server");
    let echo = wait_held(&tr, 1).await;
    assert_eq!(
        (echo[0].direction.as_str(), echo[0].body.as_str()),
        ("s2c", "to-server")
    );
    tr.intercept()
        .forward(echo[0].id, None)
        .expect("forward echo");
    assert_eq!(ws_read_text(&mut ws).await, "to-server");
    assert!(tr.ws_send("nope", true, false, Vec::new()).is_err());
    // Larger than a page preview: `stream_message` reads it whole (the client skips it).
    tr.ws_send(&id, false, false, "x".repeat(10_240).into_bytes())
        .expect("inject a long message");

    tr.ws_close(&id, 1000, String::new(), None).expect("close");
    let closed = timeout(TEST_TIMEOUT, async {
        use futures_util::StreamExt;
        loop {
            match ws.next().await {
                Some(Ok(WsMsg::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the client saw the close");

    // Recorded: the edit, the injections and the dropped message, marked as such.
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    let (payloads, long_seq) = loop {
        let msgs = tr.stream_messages(&id, 0, 50).expect("stream messages").0;
        let long = msgs.iter().find(|m| m.size == 10_240).map(|m| m.seq);
        assert!(msgs.iter().all(|m| m.dropped == (m.payload == "drop-me")));
        let p: Vec<String> = msgs.into_iter().map(|m| m.payload).collect();
        if (p.iter().filter(|x| *x == "to-server").count() >= 2 && long.is_some())
            || tokio::time::Instant::now() > deadline
        {
            break (p, long);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let long_seq = long_seq.expect("the long message is recorded");
    let whole = tr
        .stream_message(&id, long_seq)
        .expect("read")
        .expect("found");
    assert_eq!(whole.payload.len(), 10_240);
    assert!(tr.stream_message(&id, 9_999).expect("read").is_none());
    assert!(payloads.iter().any(|p| p == "HELLO"), "{payloads:?}");
    assert!(payloads.iter().any(|p| p == "to-client"), "{payloads:?}");
    assert!(
        payloads.iter().any(|p| p == "drop-me") && !payloads.iter().any(|p| p == "hello"),
        "{payloads:?}"
    );
    let transcript = tr
        .stream_transcript(&id, 1 << 20)
        .expect("transcript")
        .expect("a stream");
    let client = transcript.client.expect("a WebSocket has a client side");
    assert!(client.contains("drop-me"), "{client}");
    assert!(client.contains(" dropped\n"), "{client}");
    // The server never sent what was injected into the client.
    assert!(
        transcript.server.contains("to-server"),
        "{}",
        transcript.server
    );
    assert!(
        !transcript.server.contains("to-client"),
        "{}",
        transcript.server
    );
    assert!(
        transcript.server.contains(" bytes=0 injected\n"),
        "{}",
        transcript.server
    );
    let gone = timeout(TEST_TIMEOUT, async {
        while !tr.websockets().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(gone.is_ok(), "a closed WebSocket leaves the live list");

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

/// Recorded messages of `id` as `(direction, payload)`, once `done` holds (or the timeout).
async fn wait_messages(
    tr: &Traffic,
    id: &str,
    done: impl Fn(&[(String, String)]) -> bool,
) -> Vec<(String, String)> {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let msgs: Vec<(String, String)> = tr
            .stream_messages(id, 0, 100)
            .expect("stream messages")
            .0
            .into_iter()
            .filter(|m| m.direction != "meta")
            .map(|m| (m.direction, m.payload))
            .collect();
        if done(&msgs) || tokio::time::Instant::now() > deadline {
            return msgs;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_not_live(tr: &Traffic, id: &str) -> bool {
    timeout(TEST_TIMEOUT, async {
        while tr.websockets().iter().any(|w| w.exchange_id == id) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

async fn open_owned(tr: &Arc<Traffic>, url: String, hooks: bool) -> String {
    let opened = timeout(
        TEST_TIMEOUT,
        tr.ws_open(kage_proxy::WsOpenRequest {
            url,
            tag: "t1".to_owned(),
            hooks,
            ..kage_proxy::WsOpenRequest::default()
        }),
    )
    .await
    .expect("open timeout")
    .expect("open");
    assert_eq!(opened.status, 101);
    assert!(opened.url.starts_with("ws://"), "{}", opened.url);
    opened.exchange_id
}

#[tokio::test]
async fn owned_ws_sends_records_and_closes() {
    use kage_proxy::WsSendError;
    let tmp = TempDir::new("ws-owned");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let (origin, origin_task) = ws_echo_origin().await;
    let id = open_owned(&tr, format!("http://{origin}/chat"), false).await;
    let live = tr.websockets();
    assert!(
        live.iter()
            .any(|w| w.exchange_id == id && w.owned && w.live),
        "{live:?}"
    );
    tr.ws_send(&id, true, false, b"hi".to_vec()).expect("send");
    let msgs = wait_messages(&tr, &id, |m| m.len() >= 2).await;
    assert_eq!(
        msgs,
        [
            ("c2s".to_owned(), "hi".to_owned()),
            ("s2c".to_owned(), "hi".to_owned())
        ],
        "what was sent and the echo are recorded"
    );
    assert_eq!(
        tr.ws_send(&id, false, false, b"x".to_vec()),
        Err(WsSendError::NoClient)
    );
    assert_eq!(
        tr.ws_close(&id, 1000, String::new(), Some(false)),
        Err(WsSendError::NoClient)
    );
    tr.ws_close(&id, 1000, "bye".to_owned(), None)
        .expect("close");
    assert!(
        wait_not_live(&tr, &id).await,
        "a closed socket leaves the list"
    );
    assert_eq!(
        tr.ws_send(&id, true, false, b"late".to_vec()),
        Err(WsSendError::NotLive)
    );
    origin_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn owned_ws_applies_rules_when_hooks_on() {
    let tmp = TempDir::new("ws-owned-rules");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let (origin, origin_task) = ws_echo_origin().await;
    let rules = Set::compile(
        &[RewriteRule {
            id: 7,
            name: "ws".to_owned(),
            enabled: true,
            phase: "ws_message".to_owned(),
            matchers: Matchers {
                direction: "c2s".to_owned(),
                ..Matchers::default()
            },
            actions: Some(vec![Action {
                typ: "replace_body".to_owned(),
                regex: "p.ng".to_owned(),
                value: "pong".to_owned(),
                literal: true,
                ..Action::default()
            }]),
            ..RewriteRule::default()
        }],
        Options::default(),
    );
    assert!(rules.load_errors().is_empty(), "{:?}", rules.load_errors());
    tr.set_rewrite_rules(Some(Arc::new(rules)));
    let hooked = open_owned(&tr, format!("ws://{origin}/a"), true).await;
    tr.ws_send(&hooked, true, false, b"p.ng ping".to_vec())
        .expect("send");
    let msgs = wait_messages(&tr, &hooked, |m| m.len() >= 2).await;
    assert_eq!(
        msgs,
        [
            ("c2s".to_owned(), "pong ping".to_owned()),
            ("s2c".to_owned(), "pong ping".to_owned())
        ]
    );
    let plain = open_owned(&tr, format!("ws://{origin}/b"), false).await;
    tr.ws_send(&plain, true, false, b"p.ng".to_vec())
        .expect("send");
    let msgs = wait_messages(&tr, &plain, |m| m.len() >= 2).await;
    assert_eq!(msgs[0], ("c2s".to_owned(), "p.ng".to_owned()), "hooks off");
    for id in [&hooked, &plain] {
        tr.ws_close(id, 1000, String::new(), None).expect("close");
        assert!(wait_not_live(&tr, id).await);
    }
    origin_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn one_sided_close_reaches_the_peer() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = TempDir::new("ws-close-client");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = ws_echo_origin().await;
    let proxy = tr.proxy_addr().trim_start_matches("http://").to_owned();
    let mut tunnel = TcpStream::connect(&proxy).await.expect("connect proxy");
    tunnel
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("write connect");
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tunnel.read(&mut chunk).await.expect("read connect");
        assert!(n > 0, "proxy closed the CONNECT");
        head.extend_from_slice(&chunk[..n]);
    }
    let (mut ws, _) = timeout(
        TEST_TIMEOUT,
        tokio_tungstenite::client_async(format!("ws://{origin}/chat"), tunnel),
    )
    .await
    .expect("ws handshake timeout")
    .expect("ws handshake");
    let id = timeout(TEST_TIMEOUT, async {
        loop {
            if let Some(w) = tr.websockets().into_iter().find(|w| w.live) {
                return w.exchange_id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the socket is live");
    tr.ws_close(&id, 4000, "bye".to_owned(), Some(false))
        .expect("close the client side");
    let frame = timeout(TEST_TIMEOUT, async {
        loop {
            match ws.next().await {
                Some(Ok(WsMsg::Close(cf))) => return cf,
                Some(Ok(_)) => {}
                other => panic!("no Close frame: {other:?}"),
            }
        }
    })
    .await
    .expect("close timeout");
    let frame = frame.expect("a close frame");
    assert_eq!(
        (u16::from(frame.code), frame.reason.as_str()),
        (4000, "bye")
    );
    // The client's Close reply goes on to the server, which ends the relay.
    let _ = timeout(TEST_TIMEOUT, async { while ws.next().await.is_some() {} }).await;
    assert!(wait_not_live(&tr, &id).await, "the relay ended");
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn websocket_page_lists_recorded_sockets() {
    let tmp = TempDir::new("ws-page");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let (origin, origin_task) = ws_echo_origin().await;
    let a = open_owned(&tr, format!("ws://{origin}/alpha"), false).await;
    // Distinct handshake seconds keep the order deterministic.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let b = open_owned(&tr, format!("ws://{origin}/beta"), false).await;
    tr.ws_send(&b, true, false, b"x".to_vec()).expect("send");
    wait_messages(&tr, &b, |m| m.len() >= 2).await;
    tr.ws_close(&a, 1000, String::new(), None).expect("close");
    assert!(wait_not_live(&tr, &a).await);

    let (rows, next) = tr.websocket_page("ws", "", None, None, 10).expect("page");
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, [b.as_str(), a.as_str()], "newest first");
    assert!(next.is_none());
    assert_eq!(rows[0].messages, 2);
    assert_eq!(rows[0].tag, "t1");
    let (rows, _) = tr
        .websocket_page("ws", "ALPHA", None, None, 10)
        .expect("page");
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        [a.as_str()]
    );
    let live: std::collections::HashSet<String> =
        tr.websockets().into_iter().map(|w| w.exchange_id).collect();
    let (rows, _) = tr
        .websocket_page("ws", "", Some(&live), None, 10)
        .expect("page");
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        [b.as_str()]
    );
    let (first, next) = tr.websocket_page("ws", "", None, None, 1).expect("page");
    assert_eq!(first[0].id, b);
    let (second, last) = tr
        .websocket_page("ws", "", None, next.as_deref(), 1)
        .expect("page");
    assert_eq!(second[0].id, a);
    assert!(last.is_none());
    origin_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn a_blob_names_the_tags_that_store_it() {
    let tmp = TempDir::new("blob-tags");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let (origin, origin_task) = ws_echo_origin().await;
    // The message is longer than a row keeps; the socket's tag is `t1`.
    let long = vec![b'x'; 300 * 1024];
    let id = open_owned(&tr, format!("ws://{origin}/"), false).await;
    tr.ws_send(&id, true, false, long.clone()).expect("send");
    wait_messages(&tr, &id, |m| m.len() >= 2).await;
    let (messages, _) = tr.stream_messages(&id, 0, 10).expect("messages");
    let hash = messages
        .into_iter()
        .map(|m| m.blob)
        .find(|hash| !hash.is_empty())
        .expect("a message stored as a blob");
    assert_eq!(tr.blob_tags(&hash).expect("tags"), ["t1"]);

    // The same bytes, sent by others in other ways.
    for tag in ["t2-i1", "t2-i1", ""] {
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: "https://h/".into(),
            tag: tag.into(),
            response_body: long.clone(),
            ..RawExchange::default()
        })
        .expect("record");
    }
    tr.record_raw_tcp_stream(
        RawTcpCapture {
            tag: "t3-i1".into(),
            host: "h".into(),
            c2s_data: long.clone(),
            ..RawTcpCapture::default()
        },
        64,
    )
    .expect("record tcp");
    tr.record_raw_udp_datagram(
        RawUdpCapture {
            tag: "t4-i1".into(),
            host: "h".into(),
            direction: "c2s".into(),
            payload: long,
            ..RawUdpCapture::default()
        },
        64,
    )
    .expect("record udp");
    let mut tags = tr.blob_tags(&hash.to_uppercase()).expect("tags");
    tags.sort_unstable();
    assert_eq!(tags, ["", "t1", "t2-i1", "t3-i1", "t4-i1"]);
    assert!(tr.blob_tags(&"0".repeat(64)).expect("tags").is_empty());
    origin_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn websocket_page_lists_event_streams_by_kind() {
    let tmp = TempDir::new("sse-page");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let sse = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://h/events".into(),
            status: 200,
            response_headers: vec![(
                "Content-Type".into(),
                "text/event-stream; charset=utf-8".into(),
            )],
            response_body: b"data: hi\n\n".to_vec(),
            ..RawExchange::default()
        })
        .expect("record sse");
    tr.record_raw(RawExchange {
        method: "GET".into(),
        url: "https://h/page".into(),
        status: 200,
        response_headers: vec![("Content-Type".into(), "text/html".into())],
        ..RawExchange::default()
    })
    .expect("record html");
    let (rows, _) = tr.websocket_page("sse", "", None, None, 10).expect("page");
    assert_eq!(
        rows.iter()
            .map(|r| (r.id.as_str(), r.kind.as_str()))
            .collect::<Vec<_>>(),
        [(sse.as_str(), "sse")]
    );
    let (rows, _) = tr.websocket_page("ws", "", None, None, 10).expect("page");
    assert!(rows.is_empty(), "no WebSocket recorded: {rows:?}");
    let (rows, _) = tr
        .websocket_page("all", "events", None, None, 10)
        .expect("page");
    assert_eq!(rows.len(), 1);
    tr.close().expect("close");
}

#[tokio::test]
async fn ws_replay_sends_records_and_reports() {
    use kage_proxy::{WsReplayMessage, WsReplayRequest};

    let tmp = TempDir::new("ws-replay");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    let (origin, origin_task) = ws_echo_origin().await;
    let text = |s: &str| WsReplayMessage {
        data: s.as_bytes().to_vec(),
        ..WsReplayMessage::default()
    };
    let res = timeout(
        TEST_TIMEOUT,
        tr.replay_ws(
            WsReplayRequest {
                url: format!("ws://{origin}/chat"),
                headers: vec![ReplayHeader {
                    name: "Origin".to_owned(),
                    value: "https://evil.test".to_owned(),
                }],
                // The delay lets the echo of `a` arrive before `b` goes out.
                messages: vec![
                    text("a"),
                    WsReplayMessage {
                        delay_ms: 200,
                        ..text("b")
                    },
                ],
                idle_ms: 300,
                parent_id: "p1".to_owned(),
                ..WsReplayRequest::default()
            },
            None,
        ),
    )
    .await
    .expect("replay timeout")
    .expect("replay");
    assert_eq!((res.status, res.sent, res.received), (101, 2, 2), "{res:?}");
    let meta = tr.meta(&res.exchange_id).expect("meta");
    assert_eq!(meta.origin, "repeater");
    assert_eq!(meta.parent_id, "p1");
    let (req_head, _) = tr.get(&res.exchange_id).expect("get");
    assert!(req_head.contains("https://evil.test"), "{req_head}");
    let (msgs, _) = tr
        .stream_messages(&res.exchange_id, 0, 10)
        .expect("messages");
    let convo: Vec<(String, String)> = msgs.into_iter().map(|m| (m.direction, m.payload)).collect();
    let pair = |d: &str, p: &str| (d.to_owned(), p.to_owned());
    assert_eq!(
        convo,
        [
            pair("c2s", "a"),
            pair("s2c", "a"),
            pair("c2s", "b"),
            pair("s2c", "b")
        ]
    );

    // An origin refusing the upgrade: its status, nothing recorded.
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind 403");
    let refuse = ln.local_addr().expect("403 addr");
    let refuse_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = ln.accept().await {
            let mut buf = [0u8; 2048];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let res = tr
        .replay_ws(
            WsReplayRequest {
                url: format!("ws://{refuse}/chat"),
                ..WsReplayRequest::default()
            },
            None,
        )
        .await
        .expect("refused replay");
    assert_eq!(res.status, 403);
    assert!(res.exchange_id.is_empty());

    refuse_task.abort();
    origin_task.abort();
    tr.close().expect("close");
}

#[test]
fn import_spec_rejects_hostile_documents() {
    let tmp = TempDir::new("import-spec-hostile");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    // A server variable whose default names itself is substituted once, not forever.
    let looping = r#"{"openapi":"3.0.0","servers":[{"url":"https://{x}.test","variables":{"x":{"default":"{x}{x}"}}}],"paths":{"/a":{"get":{}}}}"#;
    match tr.import_spec(looping.as_bytes(), SpecImportOptions::default()) {
        Ok(res) => assert_eq!(res.imported, 0, "{res:?}"),
        Err(err) => assert!(matches!(err, kage_proxy::Error::InvalidSpec(_)), "{err}"),
    }
    // A self-referencing schema with many properties stays bounded.
    let props: String = (0..12)
        .map(|i| format!(r##""p{i}":{{"$ref":"#/components/schemas/A"}}"##))
        .collect::<Vec<_>>()
        .join(",");
    let recursive = format!(
        r##"{{"openapi":"3.0.0","servers":[{{"url":"https://api.test"}}],"components":{{"schemas":{{"A":{{"type":"object","properties":{{{props}}}}}}}}},"paths":{{"/a":{{"post":{{"requestBody":{{"content":{{"application/json":{{"schema":{{"$ref":"#/components/schemas/A"}}}}}}}}}}}}}}}}"##
    );
    let res = tr
        .import_spec(recursive.as_bytes(), SpecImportOptions::default())
        .expect("recursive import");
    assert_eq!(res.imported, 1, "{res:?}");
    // A header example carrying a line break fails that operation.
    let injected = r#"{"openapi":"3.0.0","servers":[{"url":"https://api.test"}],"paths":{"/h":{"get":{"parameters":[{"name":"X-A","in":"header","example":"a\nHost: evil.test"}]}}}}"#;
    let res = tr
        .import_spec(injected.as_bytes(), SpecImportOptions::default())
        .expect("injected import");
    assert_eq!((res.imported, res.failed), (0, 1), "{res:?}");
    assert!(res.errors[0].reason.contains("line break"), "{res:?}");
    tr.close().expect("close");
}

#[tokio::test]
async fn persona_macros_learn_cookies_expand_and_decode() {
    use http_body_util::BodyExt as _;
    use kage_session::{ExtractFrom, ExtractTo, Extraction, MacroStep, Persona, RefreshMacro};

    let tmp = TempDir::new("persona-macros");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    let bodies: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&bodies);
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(move |req: Request<Incoming>| {
                            let seen = Arc::clone(&seen);
                            async move {
                                let path = req.uri().path().to_owned();
                                let body = req.into_body().collect().await.map(|b| b.to_bytes());
                                seen.lock().expect("bodies").push(
                                    String::from_utf8_lossy(&body.unwrap_or_default()).into_owned(),
                                );
                                let resp = if path == "/login" {
                                    let mut r =
                                        build_resp("text/plain", None, Bytes::from_static(b"ok"));
                                    r.headers_mut().insert(
                                        "set-cookie",
                                        http::HeaderValue::from_static("sid=new; Path=/"),
                                    );
                                    r
                                } else {
                                    let mut gz = Vec::new();
                                    let mut e = GzEncoder::new(&mut gz, Compression::default());
                                    e.write_all(br#"{"t":"Z"}"#).expect("gzip");
                                    e.finish().expect("gzip end");
                                    build_resp("application/json", Some("gzip"), Bytes::from(gz))
                                };
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    let login = tr
        .record_raw(RawExchange {
            method: "POST".into(),
            url: format!("http://{addr}/login"),
            request_body: b"u=recorded".to_vec(),
            ..RawExchange::default()
        })
        .expect("record login");
    let token = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: format!("http://{addr}/token"),
            ..RawExchange::default()
        })
        .expect("record token");
    let resolve: kage_proxy::Resolve = Arc::new(|host: String, port: u16| {
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(Iterator::collect)
                .map_err(|e| e.to_string())
        })
    });
    let gate: kage_proxy::MacroGate = Arc::new(move |_: &reqwest::Url, _: &str| {
        let resolve = Arc::clone(&resolve);
        Box::pin(async move {
            Ok(kage_proxy::MacroAdmit {
                resolve: Some(resolve),
                wire_check: None,
                permit: None,
            })
        })
    });
    let expand: kage_proxy::MacroExpand =
        Arc::new(|t: &str| Ok(t.replace("{{acct:a.user}}", "alice")));

    // A one-step macro without extraction learns its Set-Cookie.
    tr.sessions().upsert(Persona {
        key: "one".into(),
        refresh: Some(RefreshMacro {
            exchange_id: login.clone(),
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    tr.refresh_persona("one", Some(Arc::clone(&gate)), None, None, None, None)
        .await
        .expect("one-step refresh");
    let state = tr.sessions().snapshot("one").expect("persona").0;
    assert!(
        state
            .cookies
            .iter()
            .any(|c| c.name == "sid" && c.value == "new"),
        "{state:?}"
    );

    // Step templates expand at send time.
    tr.sessions().upsert(Persona {
        key: "tpl".into(),
        refresh: Some(RefreshMacro {
            exchange_id: login.clone(),
            steps: vec![MacroStep {
                exchange_id: login.clone(),
                body: Some("u={{acct:a.user}}".into()),
                ..MacroStep::default()
            }],
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    tr.refresh_persona(
        "tpl",
        Some(Arc::clone(&gate)),
        Some(expand),
        None,
        None,
        None,
    )
    .await
    .expect("templated refresh");
    assert!(
        bodies
            .lock()
            .expect("bodies")
            .iter()
            .any(|b| b == "u=alice"),
        "{:?}",
        bodies.lock().expect("bodies")
    );

    // A step from a WebSocket sends its handshake, not what was said on the socket.
    let (ws_origin, ws_task) = ws_echo_origin().await;
    let socket = tr
        .replay_ws(
            kage_proxy::WsReplayRequest {
                url: format!("ws://{ws_origin}/chat"),
                messages: vec![kage_proxy::WsReplayMessage {
                    data: b"said on the socket".to_vec(),
                    ..kage_proxy::WsReplayMessage::default()
                }],
                idle_ms: 200,
                ..kage_proxy::WsReplayRequest::default()
            },
            None,
        )
        .await
        .expect("ws replay")
        .exchange_id;
    tr.sessions().upsert(Persona {
        key: "ws".into(),
        refresh: Some(RefreshMacro {
            exchange_id: socket.clone(),
            steps: vec![MacroStep {
                exchange_id: socket,
                url: Some(format!("http://{addr}/login")),
                ..MacroStep::default()
            }],
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    bodies.lock().expect("bodies").clear();
    tr.refresh_persona("ws", Some(Arc::clone(&gate)), None, None, None, None)
        .await
        .expect("refresh from a socket");
    assert_eq!(*bodies.lock().expect("bodies"), [""]);
    ws_task.abort();

    // A gzip reply through the proxy is decoded, so JSON pointers read it.
    let res = tr
        .replay(
            ReplayRequest {
                method: "GET".into(),
                url: format!("http://{addr}/token"),
                mode: ReplayMode::Proxy,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("proxy replay");
    assert_eq!(res.body, br#"{"t":"Z"}"#);
    tr.sessions().upsert(Persona {
        key: "json".into(),
        refresh: Some(RefreshMacro {
            exchange_id: token,
            extract: vec![Extraction {
                from: ExtractFrom::JsonPointer {
                    pointer: "/t".into(),
                },
                to: ExtractTo::Header {
                    name: "Authorization".into(),
                    template: "Bearer {}".into(),
                },
            }],
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    tr.refresh_persona("json", Some(Arc::clone(&gate)), None, None, None, None)
        .await
        .expect("json refresh");
    let state = tr.sessions().snapshot("json").expect("persona").0;
    assert_eq!(
        state.headers,
        [("Authorization".to_owned(), "Bearer Z".to_owned())]
    );

    // A browser login runs through the hook: its cookie and header land in the persona,
    // replacing same-named ones; without a hook the refresh fails.
    let login = kage_session::BrowserLogin {
        profile: "p1".into(),
        steps: vec![kage_session::BrowserStep::Goto {
            url: format!("http://{addr}/login"),
        }],
        ..kage_session::BrowserLogin::default()
    };
    tr.sessions().upsert(Persona {
        key: "web".into(),
        state: kage_session::PersonaState {
            headers: vec![("X-Csrf".into(), "old".into())],
            cookies: Vec::new(),
            ..kage_session::PersonaState::default()
        },
        refresh: Some(RefreshMacro {
            browser: Some(login.clone()),
            ..RefreshMacro::default()
        }),
        ..Persona::default()
    });
    let err = tr
        .refresh_persona("web", Some(Arc::clone(&gate)), None, None, None, None)
        .await
        .expect_err("no browser hook");
    assert!(err.to_string().contains("browser"), "{err}");
    let seen_login: Arc<std::sync::Mutex<Option<kage_session::BrowserLogin>>> = Arc::default();
    let seen2 = Arc::clone(&seen_login);
    let hook: kage_proxy::MacroBrowser = Arc::new(move |l, _deadline| {
        *seen2.lock().expect("seen") = Some(l);
        Box::pin(async {
            Ok(kage_session::BrowserHarvest {
                cookies: vec![kage_session::SessionCookie {
                    name: "sid".into(),
                    value: "browser".into(),
                    domain: "127.0.0.1".into(),
                    host_only: true,
                    path: "/".into(),
                    secure: false,
                    expires: None,
                }],
                headers: vec![("X-Csrf".into(), "new".into())],
            })
        })
    });
    tr.refresh_persona("web", Some(gate), None, Some(hook), None, None)
        .await
        .expect("browser refresh");
    assert_eq!(seen_login.lock().expect("seen").as_ref(), Some(&login));
    let state = tr.sessions().snapshot("web").expect("persona").0;
    assert_eq!(state.headers, [("X-Csrf".to_owned(), "new".to_owned())]);
    assert_eq!(
        state
            .cookies
            .iter()
            .map(|c| (c.name.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        [("sid", "browser")]
    );
    server.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercept_url_edit_rewrites_host_and_body_edit_drops_encoding() {
    let tmp = TempDir::new("intercept-host");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (first, first_task) = spawn_echo_origin(false).await;
    let (second, second_task) = spawn_echo_origin(false).await;
    let mine = tagged(&tr, "t1-h");
    let ic = Arc::clone(tr.intercept());

    // A URL edit to another authority goes there: its `Host` follows the URL.
    ic.set_config(intercept_cfg(&["t1-h"], false, 0));
    let req = tokio::spawn(mine.get(format!("http://{first}/a")).send());
    let items = wait_held(&tr, 1).await;
    first_task.abort();
    let edit = InterceptEdit {
        url: Some(format!("http://{second}/b")),
        ..InterceptEdit::default()
    };
    ic.forward(items[0].id, Some(edit)).expect("forward");
    assert_eq!(body_of(req).await, (200, "path=/b edit=".to_owned()));

    // A new body for a gzip response is sent as is, without the stale encoding.
    ic.set_config(intercept_cfg(&["t1-h"], true, 0));
    let req = tokio::spawn(mine.get(format!("http://{second}/gz")).send());
    let items = wait_held(&tr, 1).await;
    ic.forward(items[0].id, None).expect("forward request");
    let items = wait_held_response(&tr).await;
    assert!(
        !items[0]
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")),
        "{:?}",
        items[0].headers
    );
    let edit = InterceptEdit {
        body: Some("x".to_owned()),
        ..InterceptEdit::default()
    };
    ic.forward(items[0].id, Some(edit))
        .expect("forward response");
    let resp = timeout(TEST_TIMEOUT, req)
        .await
        .expect("request timeout")
        .expect("join")
        .expect("request ok");
    assert!(resp.headers().get("content-encoding").is_none());
    assert_eq!(resp.text().await.expect("body"), "x");

    second_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn intercepted_request_keeps_typed_content_length() {
    let tmp = TempDir::new("intercept-cl");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    // A raw origin: records the request bytes it got (head, then Content-Length bytes).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin = listener.local_addr().expect("addr");
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let origin_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = sock.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            if let Some(end) = text.find("\r\n\r\n") {
                let len: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if got.len() >= end + 4 + len {
                    break;
                }
            }
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .expect("write");
        let _ = seen_tx.send(got);
    });
    let mine = tagged(&tr, "t1-cl");
    let ic = Arc::clone(tr.intercept());
    ic.set_config(intercept_cfg(&["t1-cl"], false, 0));
    let req = tokio::spawn(mine.post(format!("http://{origin}/p")).body("orig").send());
    let items = wait_held(&tr, 1).await;
    let edit = InterceptEdit {
        headers: Some(vec![
            ("Host".to_owned(), origin.to_string()),
            ("Content-Length".to_owned(), "3".to_owned()),
        ]),
        body: Some("abcdef".to_owned()),
        keep_length: true,
        ..InterceptEdit::default()
    };
    ic.forward(items[0].id, Some(edit)).expect("forward");
    let seen = timeout(TEST_TIMEOUT, seen_rx)
        .await
        .expect("origin timeout")
        .expect("origin saw a request");
    let text = String::from_utf8_lossy(&seen).into_owned();
    assert!(
        text.to_ascii_lowercase().contains("content-length: 3\r\n"),
        "{text}"
    );
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    assert_eq!(&body[..3.min(body.len())], "abc", "{text}");
    let _ = timeout(TEST_TIMEOUT, req).await;
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intercept_owner_disowned_during_filter_is_not_orphaned() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use kage_proxy::{Hold, HoldCtx, Intercept};

    let tmp = TempDir::new("intercept-disown-race");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let ic = Arc::clone(tr.intercept());
    let weak: Arc<std::sync::OnceLock<std::sync::Weak<Intercept>>> = Arc::default();
    let _ = weak.set(Arc::downgrade(&ic));
    let alive = Arc::new(AtomicBool::new(true));
    // The first decision names owner `a`, who is disowned before the item is parked.
    ic.set_hold_filter(Some(Arc::new(move |ctx: &HoldCtx<'_>| {
        if ctx.phase != InterceptPhase::Request || !alive.swap(false, Ordering::SeqCst) {
            return None;
        }
        if let Some(ic) = weak.get().and_then(std::sync::Weak::upgrade) {
            ic.disown("a");
        }
        Some(Hold {
            timeout_secs: 0,
            owners: ["a"].map(str::to_owned).into(),
        })
    })));
    ic.set_config(intercept_cfg(&["t1-x"], false, 0));
    let req = tokio::spawn(tagged(&tr, "t1-x").get(format!("http://{origin}/r")).send());
    assert_eq!(body_of(req).await.0, 200);
    assert!(ic.items().is_empty());

    ic.set_hold_filter(None);
    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intercept_filters_on_plaintext_and_releases_by_owner() {
    use kage_proxy::{Hold, HoldCtx};

    let tmp = TempDir::new("intercept-owners");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let (origin, origin_task) = spawn_echo_origin(false).await;
    let base = format!("http://{origin}");
    let mine = tagged(&tr, "t1-o");
    let ic = Arc::clone(tr.intercept());
    // Holds a response only when its plaintext matches; owners from the request path.
    ic.set_hold_filter(Some(Arc::new(|ctx: &HoldCtx<'_>| {
        let owners = if ctx.flow.request.url.query() == Some("both") {
            ["a", "b"].map(str::to_owned).into()
        } else {
            ["a"].map(str::to_owned).into()
        };
        match ctx.phase {
            InterceptPhase::Request => None,
            _ => ctx
                .flow
                .response
                .as_ref()
                .filter(|r| r.header.has("Content-Encoding"))
                .and_then(|r| r.body.as_deref())
                .is_some_and(|b| b == b"plain-gz")
                .then_some(Hold {
                    timeout_secs: 0,
                    owners,
                }),
        }
    })));
    ic.set_config(intercept_cfg(&["t1-o"], true, 0));

    // The gzip body is matched decoded.
    let a_only = tokio::spawn(mine.get(format!("{base}/gz")).send());
    let items = wait_held_response(&tr).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].body, "plain-gz");

    // Disowning: an item held by `a` alone goes; one also held by `b` stays.
    let both = tokio::spawn(mine.get(format!("{base}/gz?both")).send());
    wait_held(&tr, 2).await;
    ic.disown("a");
    assert_eq!(body_of(a_only).await.0, 200);
    let left = wait_held(&tr, 1).await;
    assert!(left[0].url.ends_with("/gz?both"), "{left:?}");
    ic.disown("b");
    assert_eq!(body_of(both).await.0, 200);
    assert!(ic.items().is_empty());

    origin_task.abort();
    proxy_task.abort();
    tr.close().expect("close");
}

#[tokio::test]
async fn socks5_udp_slow_resolve_does_not_hold_up_other_datagrams() {
    let tmp = TempDir::new("socks5-udp-slow-resolve");
    let (tr, proxy_task) = open_live_traffic(tmp.path()).await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let SocketAddr::V4(echo_v4) = echo.local_addr().expect("echo addr") else {
        panic!("expected v4");
    };
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], src).await;
        }
    });
    // `slow.test` never resolves; anything else is the echo server.
    let resolver: Udp4ResolverFn = Arc::new(move |_cancel: CancellationToken, addr: String| {
        Box::pin(async move {
            if addr.starts_with("slow.test") {
                std::future::pending::<()>().await;
            }
            Ok(echo_v4)
        })
    });
    let s5_addr = tr
        .start_socks5(Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            enable_udp: true,
            resolve_udp4: Some(resolver),
            ..Socks5Config::default()
        })
        .await
        .expect("start socks5");

    let mut ctrl = TcpStream::connect(&s5_addr).await.expect("connect socks5");
    ctrl.write_all(&[5, 1, 0]).await.expect("greet");
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.expect("greet resp");
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp assoc");
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.expect("assoc rep");
    assert_eq!(rep[1], 0);
    let relay = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([rep[8], rep[9]]),
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");

    // Datagram A to a name whose resolve never ends (SOCKS5 domain address).
    let mut a = vec![0, 0, 0, 3, 9];
    a.extend_from_slice(b"slow.test");
    a.extend_from_slice(&53u16.to_be_bytes());
    a.extend_from_slice(b"stuck");
    client.send_to(&a, relay).await.expect("send A");
    // Datagram B still goes out at once.
    let b = build_socks5_udp_packet(*echo_v4.ip(), echo_v4.port(), b"fast").expect("pkt");
    client.send_to(&b, relay).await.expect("send B");
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("B answered while A still resolves")
        .expect("recv");
    let (_, _, _, payload) = parse_socks5_udp_header(&buf[..n]).expect("reply");
    assert_eq!(payload, b"fast");

    drop(ctrl);
    echo_task.abort();
    tr.close().expect("close");
    let _ = proxy_task.await;
}

#[tokio::test]
async fn tcp_reverse_relays_raw_and_records_http() {
    let tmp = TempDir::new("tcp-reverse");
    let tr = Traffic::open(tmp.path(), TrafficOptions::new("")).expect("open");
    assert!(
        tr.start_tcp_reverse(TcpReverseConfig {
            listen: "127.0.0.1:0".to_owned(),
            target: "no-port".to_owned(),
            ..TcpReverseConfig::default()
        })
        .await
        .is_err(),
        "the target needs a port"
    );

    // A raw echo origin: the stream is relayed and recorded with the target.
    let echo_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_ln.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });
    let raw_addr = tr
        .start_tcp_reverse(TcpReverseConfig {
            listen: "127.0.0.1:0".to_owned(),
            target: echo_addr.to_string(),
            ..TcpReverseConfig::default()
        })
        .await
        .expect("start raw tcp reverse");
    let mut c = TcpStream::connect(&raw_addr).await.expect("connect");
    c.write_all(b"reverse-ping").await.expect("write");
    let mut buf = [0u8; 32];
    let n = timeout(TEST_TIMEOUT, c.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(&buf[..n], b"reverse-ping");
    drop(c);

    // A plain HTTP origin: the request is recorded as an exchange.
    let http_ln = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_ln.local_addr().expect("http addr");
    let http_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let http_rev = tr
        .start_tcp_reverse(TcpReverseConfig {
            listen: "127.0.0.1:0".to_owned(),
            target: http_addr.to_string(),
            ..TcpReverseConfig::default()
        })
        .await
        .expect("start http tcp reverse");
    let mut c = TcpStream::connect(&http_rev).await.expect("connect http");
    c.write_all(
        format!("GET /via-reverse HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("write request");
    let mut resp = Vec::new();
    timeout(TEST_TIMEOUT, c.read_to_end(&mut resp))
        .await
        .expect("response timeout")
        .expect("read response");
    let resp = String::from_utf8_lossy(&resp);
    assert!(
        resp.starts_with("HTTP/1.1 200") && resp.ends_with("ok"),
        "{resp}"
    );

    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        tr.flush();
        let (raw, _) = tr
            .list_raw_tcp_streams(&RawTcpFilter::default())
            .expect("list raw");
        let (rows, _) = tr.page(&PageQuery::default(), 0, 10).expect("page");
        let raw_ok = raw
            .iter()
            .any(|r| r.c2s_preview == b"reverse-ping" && r.port == i32::from(echo_addr.port()));
        let http_ok = rows
            .iter()
            .any(|r| r.url.ends_with("/via-reverse") && r.tag == "tcp-reverse");
        if raw_ok && http_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "raw {raw:?} exchanges {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tr.close().expect("close");
    echo_task.abort();
    http_task.abort();
}

#[tokio::test]
async fn internal_page_is_served_locally_and_not_recorded() {
    let tmp = TempDir::new("internal-page");
    let (tr, _task) = open_live_traffic(tmp.path()).await;
    let addr = tr.proxy_addr();
    let addr = addr.trim_start_matches("http://");
    let client = client_via(&tr, &format!("http://k:profile-t@{addr}"));

    let page = client.get("http://kage/").send().await.expect("page");
    assert_eq!(page.status(), 200);
    let content_type = page.headers()["content-type"]
        .to_str()
        .expect("ascii")
        .to_owned();
    assert!(content_type.starts_with("text/html"), "{content_type}");
    assert!(
        page.text()
            .await
            .expect("body")
            .contains("Kage — proxy status")
    );

    let status: serde_json::Value = client
        .get("http://kage/api/status")
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(status["tag"], "profile-t", "{status}");

    let ca = client.get("http://kage/ca.pem").send().await.expect("ca");
    assert_eq!(ca.status(), 200);
    let want = fs::read(tr.ca_cert_path()).expect("read ca");
    assert_eq!(ca.bytes().await.expect("ca body").as_ref(), want.as_slice());

    let missing = client.get("http://kage/nope").send().await.expect("404");
    assert_eq!(missing.status(), 404);

    let probe: serde_json::Value = client
        .get("http://kage/api/probe?id=abc")
        .send()
        .await
        .expect("probe")
        .json()
        .await
        .expect("probe json");
    assert_eq!(probe, serde_json::json!({"pending": true}));

    tokio::time::sleep(Duration::from_millis(100)).await;
    tr.flush();
    let (rows, total) = tr.page(&PageQuery::default(), 0, 10).expect("page");
    assert_eq!(total, 0, "the internal page must not be recorded: {rows:?}");
}

/// Refuses every dial and records each `addr` it was asked about.
#[derive(Default)]
struct RefuseGate {
    seen: std::sync::Mutex<Vec<String>>,
}

impl kage_scope::ScopeGate for RefuseGate {
    fn route(
        &self,
        _network: String,
        addr: String,
    ) -> BoxFuture<'static, Result<kage_scope::Route, kage_scope::GateError>> {
        self.seen.lock().expect("gate lock").push(addr);
        Box::pin(async {
            Err(kage_scope::GateError::Blocked {
                code: "TEST_BLOCKED".to_owned(),
                message: "refused by the test gate".to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn internal_page_off_sends_kage_upstream() {
    let tmp = TempDir::new("internal-page-off");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let gate = Arc::new(RefuseGate::default());
    let mut opts = TrafficOptions::new(listener.local_addr().expect("addr").to_string());
    opts.internal_page = false;
    opts.scope_gate = Some(Arc::clone(&gate) as Arc<dyn kage_scope::ScopeGate>);
    let tr = Traffic::open(tmp.path(), opts).expect("open traffic");
    let tr_bg = Arc::clone(&tr);
    let task = tokio::spawn(async move {
        let _ = tr_bg.serve_listener(listener).await;
    });
    let client = proxy_client(&tr);

    let resp = client.get("http://kage/").send().await.expect("response");
    let status = resp.status();
    let body = resp.text().await.expect("body");
    assert_ne!(status, 200, "the page must not answer: {body}");
    assert!(
        !body.contains("Kage — proxy status"),
        "the page must not answer: {body}"
    );
    let seen = gate.seen.lock().expect("gate lock").clone();
    assert!(
        seen.iter().any(|a| a == "kage:80"),
        "the request goes upstream through the gate: {seen:?}"
    );

    tr.close().expect("close");
    task.abort();
}
