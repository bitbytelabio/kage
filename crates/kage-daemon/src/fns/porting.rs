//! Moving traffic in and out: HAR export/import, OpenAPI / Swagger / Postman import (each
//! operation becomes a request-only exchange to replay or scan), and request snippets (curl,
//! Python, raw HTTP).

use std::collections::BTreeMap;

use kage_proxy::{HarExportOptions, HarImportOptions, SnippetFormat, SpecImportOptions, Traffic};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::blocking;
use super::history::page_query;
use crate::daemon::Cx;
use crate::util::proxy_err;

/// Filters shared by `export.har` (those of `history.ls`).
const PAGE_OPTS: &[(&str, &str, &str)] = &[
    ("host", "string", "host substring, several with commas"),
    ("hosts", "array", "exact hosts"),
    ("method", "string", "HTTP method, several with commas"),
    (
        "status",
        "string",
        "200, 2xx, >=400, 400-403 or several with commas",
    ),
    ("path", "string", "URL path substring"),
    (
        "text",
        "string",
        "id, URL, method, content type or body text (FTS)",
    ),
    ("body", "string", "body text (FTS, ≥ 3 chars)"),
    (
        "origin",
        "string",
        "proxy, repeater, intruder, authz, sequencer, scanner, spider, macro, import, api or dns",
    ),
    ("tag", "string", "exact source tag"),
    ("since", "string", "unix seconds or age like 10m"),
    (
        "until",
        "string",
        "unix seconds or age like 10m (upper bound)",
    ),
    ("scope", "string", "in (default view), out or all"),
    (
        "regex",
        "string",
        "regex over URL, heads and decoded bodies (newest first, ≤ 5000 scanned)",
    ),
    (
        "in",
        "string",
        "with regex: any (default), req, res or resp",
    ),
    (
        "exclude_probes",
        "bool",
        "omit intruder, authz, sequencer and scanner probes (default false)",
    ),
];

/// Largest HAR file `import.har` reads.
const MAX_HAR: u64 = 2 << 30;

fn emit_import(cx: &Cx, name: &str, imported: i32) {
    if imported > 0 {
        cx.d.events.emit(
            "history-import",
            &cx.s.id,
            &format!("{name}: {imported} imported"),
            json!({"kind": name, "imported": imported}),
        );
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    let mut export_opts: Vec<(&str, &str, &str)> = vec![
        ("max", "int", "max entries (default 5000, range 1-100000)"),
        ("cursor", "string", "with regex: previous export's next"),
    ];
    export_opts.extend_from_slice(PAGE_OPTS);
    r.register(
        FnDesc::new("export.har", Effect::Mutates)
            .doc("Writes exchanges matching history.ls filters to a HAR 1.2 file, oldest first (binary bodies base64-encoded). Returns {out, exported, matched, bytes, truncated, next?}; pass next as cursor to continue a regex scan.")
            .example(r#"export.har("traffic.har", #{host: "app.t.com", status: "2xx", max: 500})"#)
            .arg("out", "path", "destination .har path (inside the project)")
            .returns("map")
            .opts(&export_opts)
            .enum_values("origin", super::history::ORIGINS)
            .enum_values("scope", super::history::SCOPES)
            .enum_values("in", super::history::SIDES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("export.har", &v);
                let out = a.req_str("out")?;
                let mut q = page_query(&cx, &a)?;
                q.hosts = a.strings("hosts");
                let max_entries = usize::try_from(a.i64_or("max", 5000)?.clamp(1, 100_000)).unwrap_or(5000);
                // Where a regex scan stopped short of the end: the export is not all matches.
                let mut regex_next = None;
                if let Some(pat) = a.str("regex") {
                    let re = regex::Regex::new(&pat).map_err(|e| {
                        CallError::usage(format!("regex: {e}"))
                            .with_hint("pass a valid Rust regex, e.g. \"token=[a-f0-9]+\"")
                    })?;
                    let (ids, next) =
                        super::history::regex_ids(&cx, &a, &q, &re, a.str("cursor"), max_entries)?;
                    regex_next = next;
                    if ids.is_empty() {
                        q.match_none = true;
                    } else {
                        q.ids = ids;
                    }
                }
                let opts = HarExportOptions {
                    creator_name: "kage".to_owned(),
                    creator_version: env!("CARGO_PKG_VERSION").to_owned(),
                    max_entries,
                    ..HarExportOptions::default()
                };
                let (doc, meta) = cx.d.traffic.export_har(&q, opts).map_err(proxy_err)?;
                let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| CallError::runtime(e.to_string()))?;
                let path = crate::confine::write_confined(&cx.d, &out, &bytes, "out")?;
                if !cx.exec {
                    super::vault::audit_reveal(&cx, &format!("export.har/{}", path.display()));
                }
                let mut out = json!({"out": path.display().to_string(), "exported": meta.exported, "matched": meta.total_matched, "bytes": bytes.len(), "truncated": meta.truncated || regex_next.is_some()});
                if let Some(n) = regex_next {
                    // The rest of the matches: export again with `cursor` set to it.
                    out["next"] = json!(n);
                }
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("import.har", Effect::Mutates)
            .doc("Imports a HAR 1.2 file's entries as exchanges (origin import; duplicates skipped). Returns {imported, skipped, failed, truncated, errors}.")
            .example(r#"import.har("capture.har", #{max: 5000})"#)
            .arg("file", "path", "source .har path (inside the project, ≤ 2 GiB)")
            .returns("map")
            .opts(&[("max", "int", "max entries (default 20000, range 1-1000000)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("import.har", &v);
                let (_, raw) = crate::confine::read_confined(&cx.d, &a.req_str("file")?, MAX_HAR, "file")?;
                let opts = HarImportOptions {
                    max_entries: usize::try_from(a.i64_or("max", 20_000)?.clamp(1, 1_000_000)).unwrap_or(20_000),
                    ..HarImportOptions::default()
                };
                let res = cx.d.traffic.import_har(&raw, opts).map_err(proxy_err)?;
                emit_import(&cx, "import.har", res.imported);
                serde_json::to_value(res).map_err(|e| CallError::runtime(e.to_string()))
            })
        },
    );
    for (name, doc, example, cap, run) in [
        (
            "import.burp",
            "Imports a Burp Suite XML items export as exchanges (origin import; duplicates skipped). Accepts raw or base64 requests/responses; returns {imported, skipped, failed, truncated, errors}.",
            r#"import.burp("burp-items.xml", #{max: 5000})"#,
            kage_proxy::MAX_BURP,
            Traffic::import_burp
                as fn(
                    &Traffic,
                    &[u8],
                    HarImportOptions,
                ) -> kage_proxy::Result<kage_proxy::HarImportResult>,
        ),
        (
            "import.mitm",
            "Imports HTTP flows from a mitmproxy dump (mitmdump -w FILE) as exchanges (origin import; duplicates skipped). Returns {imported, skipped, failed, truncated, errors}.",
            r#"import.mitm("flows.mitm", #{max: 5000})"#,
            kage_proxy::MAX_MITM,
            Traffic::import_mitm,
        ),
    ] {
        r.register(
            FnDesc::new(name, Effect::Mutates)
                .doc(doc)
                .example(example)
                .arg(
                    "file",
                    "path",
                    "source export path (inside the project, ≤ 512 MiB)",
                )
                .returns("map")
                .opts(&[("max", "int", "max entries (default 20000, range 1-1000000)")]),
            move |cx: Cx, v| {
                blocking(cx, move |cx| {
                    let a = Args::new(name, &v);
                    let (_, raw) = crate::confine::read_confined(
                        &cx.d,
                        &a.req_str("file")?,
                        cap as u64,
                        "file",
                    )?;
                    let opts = HarImportOptions {
                        max_entries: usize::try_from(a.i64_or("max", 20_000)?.clamp(1, 1_000_000))
                            .unwrap_or(20_000),
                        ..HarImportOptions::default()
                    };
                    let res = run(&cx.d.traffic, &raw, opts).map_err(proxy_err)?;
                    emit_import(&cx, name, res.imported);
                    serde_json::to_value(res).map_err(|e| CallError::runtime(e.to_string()))
                })
            },
        );
    }
    r.register(
        FnDesc::new("import.spec", Effect::Mutates)
            .doc("Imports an API spec as request-only exchanges (origin import) with example values, ready for replay or scan. Accepts OpenAPI 3 / Swagger 2 (JSON/YAML), Postman v2, GraphQL SDL/introspection or WSDL; returns {format, imported, skipped, failed, truncated, ids, handles, errors}.")
            .example(r#"import.spec("openapi.yaml", #{base_url: "https://api.t.com"})"#)
            .arg("file", "path", "source spec path (inside the project, ≤ 16 MiB)")
            .returns("map")
            .opts(&[
                ("base_url", "string", "absolute base URL overriding the document's servers/host"),
                ("vars", "map", "Postman {{name}} and OpenAPI server variables"),
                ("max", "int", "max operations (default 2000; 0 uses default)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("import.spec", &v);
                let (_, raw) = crate::confine::read_confined(&cx.d, &a.req_str("file")?, kage_proxy::MAX_SPEC_BYTES as u64, "file")?;
                let variables: BTreeMap<String, String> = match a.get("vars") {
                    None | Some(Value::Null) => BTreeMap::new(),
                    Some(Value::Object(m)) => m
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_owned)))
                        .collect(),
                    Some(_) => {
                        return Err(CallError::usage("vars must be a map of name to value")
                            .with_hint("pass e.g. vars: #{base: \"https://api.t.com\"}"));
                    }
                };
                let opts = SpecImportOptions {
                    base_url: a.str_or("base_url", ""),
                    variables,
                    max_operations: usize::try_from(a.i64_or("max", 0)?.max(0)).unwrap_or(0),
                    allowed_targets: None,
                };
                let res = cx.d.traffic.import_spec(&raw, opts).map_err(proxy_err)?;
                emit_import(&cx, "import.spec", res.imported);
                let mut out = serde_json::to_value(&res).map_err(|e| CallError::runtime(e.to_string()))?;
                out["handles"] = json!(res.ids.iter().map(|i| Handle::new(Kind::Exchange, i.clone()).to_string()).collect::<Vec<_>>());
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("export.snippet", Effect::Mutates)
            .doc("Formats a recorded request as curl (POSIX shell), python (requests) or http (raw HTTP/1.1). Keeps recorded credentials; returns {text}.")
            .example("export.snippet(\"<id>\", #{format: \"python\"})")
            .arg("id", "string", "exchange id or handle")
            .returns("map")
            .opts(&[
                ("format", "string", "curl (default), python or http"),
                ("version", "string", super::history::VERSION_DOC),
            ])
            .enum_values("version", super::history::VERSIONS)
            .enum_values("format", &["curl", "python", "http"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("export.snippet", &v);
                let h = Handle::id_of(&a.req_str("id")?, Kind::Exchange).map_err(|e| {
                    CallError::usage(e.to_string())
                        .with_hint("pass an exchange id or kage://ex/<id> from `kage ls`")
                })?;
                let format: SnippetFormat = a
                    .str_or("format", "curl")
                    .parse()
                    .map_err(|e| CallError::usage(e).with_hint("format must be curl, python or http"))?;
                let text = cx
                    .d
                    .traffic
                    .export_snippet_at(&h.id, super::history::version_of(&a, &h)?, format)
                    .map_err(proxy_err)?
                    .ok_or_else(|| {
                        CallError::not_found(format!("no exchange {}", h.id))
                            .with_hint("list recorded exchanges with `kage ls`")
                    })?;
                if !cx.exec {
                    super::vault::audit_reveal(&cx, &format!("export.snippet/{}", Handle::exchange(&h.id)));
                }
                Ok(json!({"text": text}))
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn imports_emit_history_import_event_only_when_rows_imported() {
        let td = super::super::http::test_support::TestDaemon::new("porting-import-event");
        let har = json!({
            "log": {
                "version": "1.2",
                "entries": [{
                    "startedDateTime": "2025-01-01T00:00:00Z",
                    "request": {
                        "method": "GET",
                        "url": "https://imported.test/a",
                        "httpVersion": "HTTP/1.1",
                        "headers": []
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Content-Type", "value": "text/plain"}],
                        "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}
                    }
                }]
            }
        });
        std::fs::write(td.root.join("sample.har"), har.to_string()).expect("write har");

        let mut rx = td.cx.d.events.subscribe();
        let res = td
            .call("import.har", json!({"file": "sample.har"}))
            .await
            .expect("import.har");
        assert_eq!(res["imported"], json!(1), "{res}");
        let ev = rx.try_recv().expect("history-import event");
        assert_eq!(ev.kind, "history-import");
        assert!(ev.line.contains("import.har: 1 imported"), "{}", ev.line);
        let data: Value = serde_json::from_str(&ev.json).expect("event json");
        assert_eq!(data["imported"], json!(1), "{data}");

        // Re-importing the exact same HAR skips duplicates (imported == 0) -> no event.
        let res2 = td
            .call("import.har", json!({"file": "sample.har"}))
            .await
            .expect("import.har dup");
        assert_eq!(res2["imported"], json!(0), "{res2}");
        assert!(rx.try_recv().is_err(), "no event when imported == 0");

        // OpenAPI spec import also emits history-import.
        let spec = json!({
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "servers": [{"url": "https://api.test"}],
            "paths": {
                "/ping": {
                    "get": {"responses": {"200": {"description": "ok"}}}
                }
            }
        });
        std::fs::write(td.root.join("spec.json"), spec.to_string()).expect("write spec");
        let sres = td
            .call("import.spec", json!({"file": "spec.json"}))
            .await
            .expect("import.spec");
        assert_eq!(sres["imported"], json!(1), "{sres}");
        let sev = rx.try_recv().expect("history-import spec event");
        assert_eq!(sev.kind, "history-import");
        assert!(sev.line.contains("import.spec: 1 imported"), "{}", sev.line);
        let sdata: Value = serde_json::from_str(&sev.json).expect("event json");
        assert_eq!(sdata["imported"], json!(1), "{sdata}");
    }
}
