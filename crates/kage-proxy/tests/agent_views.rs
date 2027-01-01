//! Agent views: keyset pages, scope view hidden counts, body windows and the event log.

use std::io::Write;

use kage_proxy::{
    BodySide, PageQuery, RawExchange, ScopeFilter, SiteMapQuery, Traffic, TrafficOptions,
};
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

#[test]
fn probe_responses_since_filters_by_tag_oldest_first() {
    let dir = tmp("probe-tags");
    let tr = open(&dir);
    for (tag, status) in [("a", 200), ("b", 201), ("a", 403)] {
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: "https://p.t/item?id=1".into(),
            status,
            tag: tag.into(),
            ..RawExchange::default()
        })
        .unwrap();
    }
    let got = tr
        .probe_responses_since("p.t", "/item", 0, "a", 10)
        .unwrap();
    let statuses: Vec<i32> = got.iter().map(|p| p.status).collect();
    assert_eq!(statuses, [200, 403], "tag a, oldest first");
    assert_eq!(
        tr.probe_responses_since("p.t", "/item", 0, "", 2)
            .unwrap()
            .len(),
        2,
        "no tag filter, capped by limit"
    );
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

fn scope_of(include: &[&str], exclude: &[&str]) -> ScopeRules {
    ScopeRules::parse(&ScopeFile {
        include: include.iter().map(|s| (*s).to_owned()).collect(),
        exclude: exclude.iter().map(|s| (*s).to_owned()).collect(),
        locked: false,
        enforce: false,
    })
    .unwrap()
}

fn in_scope_total(tr: &Traffic) -> i64 {
    let q = PageQuery {
        scope: ScopeFilter::In,
        ..PageQuery::default()
    };
    tr.list(&q, None, 50).unwrap().total
}

#[test]
fn scope_view_indexes_traffic_recorded_after_deletions() {
    let dir = tmp("scope-delete");
    let tr = open(&dir);
    rec(&tr, "https://a.target.test/1", "");
    rec(&tr, "https://mixed.target.test/a", "");
    rec(&tr, "https://b.other.test/3", "");
    tr.set_scope(Some(scope_of(
        &["*.target.test"],
        &["https://mixed.target.test/logout"],
    )))
    .unwrap();
    assert_eq!(in_scope_total(&tr), 2);
    // The deleted row had the highest rowid: SQLite hands it out again.
    tr.delete_host("other.test").unwrap();
    rec(&tr, "https://new.target.test/x", "");
    assert_eq!(
        in_scope_total(&tr),
        3,
        "traffic after a deletion is indexed"
    );
    tr.delete_all().unwrap();
    let db = rusqlite::Connection::open(dir.join("_index").join("index.sqlite")).unwrap();
    let rows: i64 = db
        .query_row("SELECT COUNT(*) FROM scope_ex", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0, "deleted exchanges leave no scope rows");
    let id = rec(&tr, "https://mixed.target.test/ok", "");
    assert_eq!(tr.exchange_in_scope(&id).unwrap(), Some(true));
    assert_eq!(in_scope_total(&tr), 1);
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn raw_replay_records_malformed_response_heads() {
    let dir = tmp("raw-malformed");
    let tr = open(&dir);
    let raw = |head: Option<&str>, headers: Vec<(String, String)>| RawExchange {
        method: "G@T".into(),
        url: "https://a.test/x".into(),
        status: 0,
        response_headers: headers,
        request_head_raw: head.map(str::to_owned),
        ..RawExchange::default()
    };
    let bad = vec![
        ("Bad Header".to_owned(), "1".to_owned()),
        ("x".to_owned(), "a\r\nInjected: y".to_owned()),
    ];
    let id = tr
        .record_raw(raw(
            Some("G@T /x HTTP/1.1\r\nHost: a.test\r\n"),
            bad.clone(),
        ))
        .expect("a raw replay records what it saw");
    let parts = tr.exchange_parts(&id).unwrap();
    assert_eq!(parts.meta.status, 0);
    assert!(
        parts.resp_head.contains("Bad Header: 1"),
        "{}",
        parts.resp_head
    );
    assert!(
        parts.resp_head.contains("x: a\\r\\nInjected: y"),
        "{}",
        parts.resp_head
    );
    assert!(
        !parts
            .resp_head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("injected")),
        "{}",
        parts.resp_head
    );
    assert!(tr.record_raw(raw(None, bad)).is_err());
    let ok = RawExchange {
        method: "GET".into(),
        ..raw(None, vec![("X".into(), "1".into())])
    };
    let id = tr.record_raw(ok).unwrap();
    assert_eq!(tr.exchange_parts(&id).unwrap().meta.status, 200);
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sitemap_scope_view_uses_recorded_scheme_and_port() {
    let dir = tmp("sitemap-scope");
    let tr = open(&dir);
    for url in [
        "http://localhost:8080/api/users",
        "http://localhost:3000/admin",
        "https://app.test/api/items",
        "https://app.test/admin",
        "http://app.test/api/orders",
        "https://cdn.other.net/x.js",
    ] {
        rec(&tr, url, "");
    }
    tr.set_scope(Some(scope_of(
        &["http://localhost:8080", "https://app.test/api"],
        &[],
    )))
    .unwrap();
    let map = |scope: ScopeFilter| {
        tr.sitemap(&SiteMapQuery {
            scope,
            ..SiteMapQuery::default()
        })
        .unwrap()
    };
    let endpoints = |m: &kage_proxy::SiteMap| -> Vec<(String, String)> {
        let mut v: Vec<_> = m
            .nodes
            .iter()
            .filter(|n| n.kind == "endpoint")
            .map(|n| (n.host.clone(), n.path.clone()))
            .collect();
        v.sort();
        v
    };
    let inside = map(ScopeFilter::In);
    assert_eq!(
        endpoints(&inside),
        [
            ("app.test".to_owned(), "/api/items".to_owned()),
            ("localhost".to_owned(), "/api/users".to_owned())
        ]
    );
    assert_eq!(inside.hidden_hosts, ["cdn.other.net"]);
    let outside = map(ScopeFilter::Out);
    let out_eps = endpoints(&outside);
    for (h, p) in [
        ("localhost", "/admin"),
        ("app.test", "/admin"),
        ("app.test", "/api/orders"),
        ("cdn.other.net", "/x.js"),
    ] {
        assert!(
            out_eps.contains(&(h.to_owned(), p.to_owned())),
            "{h}{p} in {out_eps:?}"
        );
    }
    let keys: Vec<&str> = outside.nodes.iter().map(|n| n.key.as_str()).collect();
    assert!(
        outside
            .nodes
            .iter()
            .all(|n| n.parent.is_empty() || keys.contains(&n.parent.as_str())),
        "{keys:?}"
    );
    assert!(outside.hidden_hosts.is_empty());
    assert_eq!(endpoints(&map(ScopeFilter::All)).len(), 6);
    tr.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn list_scope_totals_match_legacy_queries_with_mixed_host_and_ties() {
    const IN_SCOPE_SQL: &str = "(host IN (SELECT host FROM scope_hosts WHERE verdict=1) OR id IN (SELECT id FROM scope_ex WHERE verdict=1))";

    fn legacy_totals(
        db: &rusqlite::Connection,
        scope: ScopeFilter,
        extra_where: &str,
    ) -> (i64, i64, Vec<String>) {
        let mut clauses = Vec::new();
        if !extra_where.is_empty() {
            clauses.push(extra_where.to_owned());
        }
        match scope {
            ScopeFilter::In => clauses.push(IN_SCOPE_SQL.to_owned()),
            ScopeFilter::Out => clauses.push(format!("NOT {IN_SCOPE_SQL}")),
            ScopeFilter::All => {}
        }
        let w = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let total: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM exchanges{w}"), [], |r| {
                r.get(0)
            })
            .expect("legacy total");
        if scope != ScopeFilter::In {
            return (total, 0, Vec::new());
        }
        let hidden_where = if extra_where.is_empty() {
            format!(" WHERE NOT {IN_SCOPE_SQL}")
        } else {
            format!(" WHERE {extra_where} AND NOT {IN_SCOPE_SQL}")
        };
        let hidden: i64 = db
            .query_row(
                &format!("SELECT COUNT(*) FROM exchanges{hidden_where}"),
                [],
                |r| r.get(0),
            )
            .expect("legacy hidden");
        let mut hidden_hosts = Vec::new();
        if hidden > 0 {
            let mut stmt = db
                .prepare(&format!(
                    "SELECT host, COUNT(*) AS n FROM exchanges{hidden_where} GROUP BY host ORDER BY n DESC, host LIMIT 5"
                ))
                .expect("legacy top hosts stmt");
            let mut rs = stmt.query([]).expect("legacy top hosts query");
            while let Some(r) = rs.next().expect("row") {
                hidden_hosts.push(r.get::<_, String>(0).expect("host"));
            }
        }
        (total, hidden, hidden_hosts)
    }

    let dir = tmp("scope-parity");
    let tr = open(&dir);
    let rec_m = |method: &str, url: &str| {
        tr.record_raw(RawExchange {
            method: method.into(),
            url: url.into(),
            status: 200,
            response_headers: vec![("Content-Type".into(), "text/plain".into())],
            response_body: b"ok".to_vec(),
            ..RawExchange::default()
        })
        .expect("record")
    };

    // Fully in-scope hosts.
    for i in 0..3 {
        rec_m("GET", &format!("https://in1.target.test/{i}"));
    }
    rec_m("POST", "https://in2.target.test/submit");

    // Mixed host: 2 rows in scope, 3 rows out of scope (competes in top-5 hidden hosts).
    rec_m("GET", "https://mixed.target.test/api/1");
    rec_m("POST", "https://mixed.target.test/api/2");
    rec_m("GET", "https://mixed.target.test/logout");
    rec_m("GET", "https://mixed.target.test/admin/1");
    rec_m("POST", "https://mixed.target.test/admin/2");

    // Out-of-scope hosts with deliberate count ties and more than 5 hidden hosts.
    for i in 0..5 {
        rec_m("GET", &format!("https://top.other.net/{i}"));
    }
    for host in ["tie-c.other.net", "tie-a.other.net", "tie-b.other.net"] {
        for i in 0..2 {
            rec_m("GET", &format!("https://{host}/{i}"));
        }
    }
    rec_m("GET", "https://solo.other.net/0");
    rec_m("POST", "https://post-only.other.net/0");

    tr.set_scope(Some(scope_of(
        &["*.target.test"],
        &[
            "https://mixed.target.test/logout",
            "https://mixed.target.test/admin",
        ],
    )))
    .expect("set scope");

    let db = rusqlite::Connection::open(dir.join("_index").join("index.sqlite")).expect("open db");

    // Unfiltered: in, out, all (tests scoped_totals fast path).
    for scope in [ScopeFilter::In, ScopeFilter::Out, ScopeFilter::All] {
        let p = tr
            .list(
                &PageQuery {
                    scope,
                    ..PageQuery::default()
                },
                None,
                50,
            )
            .expect("list");
        let want = legacy_totals(&db, scope, "");
        assert_eq!(
            (p.total, p.hidden, p.hidden_hosts),
            want,
            "unfiltered scope={scope:?}"
        );
    }

    // Filtered: tests folded single GROUP BY path.
    let p_get = tr
        .list(
            &PageQuery {
                method: "GET".into(),
                scope: ScopeFilter::In,
                ..PageQuery::default()
            },
            None,
            50,
        )
        .expect("filtered list");
    assert_eq!(
        (p_get.total, p_get.hidden, p_get.hidden_hosts),
        legacy_totals(&db, ScopeFilter::In, "method='GET'"),
        "filtered GET scope=In"
    );

    // Explicitly verify mixed host appears in top hidden hosts and ties sort by host name.
    let p_in = tr
        .list(
            &PageQuery {
                scope: ScopeFilter::In,
                ..PageQuery::default()
            },
            None,
            50,
        )
        .expect("list in");
    assert_eq!(p_in.total, 6);
    assert_eq!(p_in.hidden, 16);
    assert_eq!(
        p_in.hidden_hosts,
        [
            "top.other.net",
            "mixed.target.test",
            "tie-a.other.net",
            "tie-b.other.net",
            "tie-c.other.net",
        ]
    );

    // Empty history still matches legacy counts.
    tr.delete_all().expect("delete all");
    let empty = tr
        .list(
            &PageQuery {
                scope: ScopeFilter::In,
                ..PageQuery::default()
            },
            None,
            50,
        )
        .expect("empty list");
    assert_eq!(
        (empty.total, empty.hidden, empty.hidden_hosts),
        legacy_totals(&db, ScopeFilter::In, ""),
        "empty store"
    );

    tr.close().expect("close");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
