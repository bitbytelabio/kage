//! Agent views: keyset pages, scope view hidden counts, body windows and the event log.

use std::io::Write;

use kage_proxy::{BodySide, PageQuery, RawExchange, ScopeFilter, Traffic, TrafficOptions};
use kage_scope::{ScopeFile, ScopeRules};

fn open(dir: &std::path::Path) -> std::sync::Arc<Traffic> {
    Traffic::open(dir, TrafficOptions::new("127.0.0.1:0")).unwrap()
}

fn rec(tr: &Traffic, url: &str, tag: &str) -> String {
    tr.record_raw(RawExchange {
        method: "GET".into(),
        url: url.into(),
        status: 200,
        tag: tag.into(),
        response_headers: vec![("Content-Type".into(), "text/plain".into())],
        response_body: b"ok".to_vec(),
        ..RawExchange::default()
    })
    .unwrap()
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kage-agent-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn keyset_pages_are_stable_while_traffic_arrives() {
    let dir = tmp("keyset");
    let tr = open(&dir);
    for i in 0..25 {
        rec(&tr, &format!("https://a.t/{i}"), "agent-x");
    }
    rec(&tr, "https://b.t/other", "human");
    let q = PageQuery {
        tag: "agent-x".into(),
        ..PageQuery::default()
    };
    let p1 = tr.list(&q, None, 10).unwrap();
    assert_eq!((p1.rows.len(), p1.total, p1.scope), (10, 25, "unset"));
    let c1 = p1.next.clone().unwrap();
    // New traffic arrives between pages; the next page must not shift.
    for i in 0..5 {
        rec(&tr, &format!("https://a.t/new{i}"), "agent-x");
    }
    let p2 = tr.list(&q, Some(&c1), 10).unwrap();
    let p3 = tr.list(&q, p2.next.as_deref(), 10).unwrap();
    assert_eq!(p3.rows.len(), 5);
    assert!(p3.next.is_none());
    let mut seen: Vec<String> = p1
        .rows
        .iter()
        .chain(&p2.rows)
        .chain(&p3.rows)
        .map(|r| r.id.clone())
        .collect();
    let n = seen.len();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), n, "pages overlap");
    assert_eq!(n, 25);
    assert!(tr.list(&q, Some("nope"), 10).is_err());
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn scope_view_hides_and_counts() {
    let dir = tmp("scope");
    let tr = open(&dir);
    rec(&tr, "https://www.target.com/a", "");
    rec(&tr, "https://app.target.com/api/u", "");
    rec(&tr, "https://app.target.com/logout", "");
    rec(&tr, "https://cdn.other.net/x.js", "");
    rec(&tr, "https://cdn.other.net/y.js", "");
    let rules = ScopeRules::parse(&ScopeFile {
        include: vec!["*.target.com".into()],
        exclude: vec!["https://app.target.com/logout".into()],
        locked: false,
        enforce: false,
    })
    .unwrap();
    tr.set_scope(Some(rules)).unwrap();
    let q = PageQuery {
        scope: ScopeFilter::In,
        ..PageQuery::default()
    };
    let p = tr.list(&q, None, 50).unwrap();
    assert_eq!((p.total, p.hidden, p.scope), (2, 3, "in"));
    assert_eq!(p.hidden_hosts, ["cdn.other.net", "app.target.com"]);
    // New hosts are synced lazily and announced once.
    rec(&tr, "https://new.target.com/", "");
    rec(&tr, "https://api.sibling.io/v1", "");
    let fresh = tr.scope_sync().unwrap();
    assert_eq!(fresh.len(), 2);
    assert!(
        fresh
            .iter()
            .any(|h| h.host == "api.sibling.io" && !h.in_scope)
    );
    assert!(tr.scope_sync().unwrap().is_empty());
    let all = tr
        .list(
            &PageQuery {
                scope: ScopeFilter::All,
                ..PageQuery::default()
            },
            None,
            50,
        )
        .unwrap();
    assert_eq!((all.total, all.hidden), (7, 0));
    let out = tr
        .list(
            &PageQuery {
                scope: ScopeFilter::Out,
                ..PageQuery::default()
            },
            None,
            50,
        )
        .unwrap();
    assert_eq!(out.total, 4);
    tr.set_scope(None).unwrap();
    assert_eq!(tr.list(&q, None, 50).unwrap().scope, "unset");
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn body_windows_decode_spilled_gzip() {
    let dir = tmp("body");
    let tr = open(&dir);
    let plain: Vec<u8> = (0..5_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    // Stored (level 0) gzip keeps the body above the inline limit, so it spills to a blob.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    gz.write_all(&plain).unwrap();
    let body = gz.finish().unwrap();
    let id = tr
        .record_raw(RawExchange {
            method: "GET".into(),
            url: "https://big.t/blob".into(),
            status: 200,
            response_headers: vec![
                ("Content-Type".into(), "text/plain".into()),
                ("Content-Encoding".into(), "gzip".into()),
            ],
            response_body: body,
            ..RawExchange::default()
        })
        .unwrap();
    let parts = tr.exchange_parts(&id).unwrap();
    assert!(parts.resp_blob.is_some());
    let r = tr.read_body(&id, BodySide::Resp, true, 2048, 100).unwrap();
    assert!(r.decoded);
    assert_eq!(r.total, 5_000_000);
    assert!(r.total_exact);
    assert_eq!(r.data, plain[2048..2148]);
    let raw = tr.read_body(&id, BodySide::Resp, false, 0, 2).unwrap();
    assert_eq!(raw.data, [0x1f, 0x8b]);
    let loc = tr.blob_location(&id, BodySide::Resp).unwrap().unwrap();
    assert_eq!(loc.compression, "zstd");
    assert_eq!(loc.content_encoding, "gzip");
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn decoded_totals_are_measured_within_a_cap() {
    let dir = tmp("bomb");
    let tr = open(&dir);
    let rec_gz = |url: &str, plain: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(plain).unwrap();
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: url.into(),
            status: 200,
            response_headers: vec![("Content-Encoding".into(), "gzip".into())],
            response_body: gz.finish().unwrap(),
            ..RawExchange::default()
        })
        .unwrap()
    };
    // 20 MiB of zeros compress to ~20 KiB: a small read must not decode it all.
    let bomb = rec_gz("https://big.t/bomb", &vec![0u8; 20 << 20]);
    let r = tr.read_body(&bomb, BodySide::Resp, true, 0, 100).unwrap();
    assert_eq!(r.data.len(), 100);
    assert!(!r.total_exact);
    assert!(r.total >= 16 << 20, "{}", r.total);
    let small = rec_gz("https://big.t/small", &[b'x'; 1024]);
    let r = tr.read_body(&small, BodySide::Resp, true, 0, 4096).unwrap();
    assert!(r.total_exact);
    assert_eq!(r.total, 1024);
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn events_persist_across_reopen() {
    let dir = tmp("events");
    let tr = open(&dir);
    let a = tr
        .append_event("oast", "s1", "KAGE-EVENT oast x", "{}")
        .unwrap();
    let b = tr
        .append_event("mail", "s1", "KAGE-EVENT mail y", "{}")
        .unwrap();
    assert!(b > a);
    tr.close().unwrap();
    drop(tr);
    let tr = open(&dir);
    assert_eq!(tr.last_event_seq().unwrap(), b);
    let c = tr
        .append_event("job-done", "", "KAGE-EVENT job-done z", "{}")
        .unwrap();
    assert!(c > b);
    let evs = tr.events_after(a, 10).unwrap();
    assert_eq!(
        evs.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        ["mail", "job-done"]
    );
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn latest_probe_response_reports_location() {
    let dir = tmp("location");
    let tr = open(&dir);
    tr.record_raw(RawExchange {
        method: "GET".into(),
        url: "https://r.t/login?x=1".into(),
        status: 302,
        response_headers: vec![("Location".into(), "https://r.t/next".into())],
        ..RawExchange::default()
    })
    .unwrap();
    let p = tr
        .latest_probe_response("r.t", "/login", 0)
        .unwrap()
        .unwrap();
    assert_eq!(p.status, 302);
    assert_eq!(p.location, "https://r.t/next");
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
