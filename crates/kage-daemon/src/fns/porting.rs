//! Moving traffic in and out: HAR export/import, OpenAPI / Swagger / Postman import (each
//! operation becomes a request-only exchange to replay or scan), and request snippets (curl,
//! Python, raw HTTP).

use std::collections::BTreeMap;

use kage_proxy::{HarExportOptions, HarImportOptions, SnippetFormat, SpecImportOptions};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::blocking;
use super::history::page_query;
use crate::daemon::Cx;
use crate::util::proxy_err;

/// Filters shared by `export.har` (those of `history.ls`).
const PAGE_OPTS: &[(&str, &str, &str)] = &[
    ("host", "string", "host substring"),
    ("hosts", "array", "exact hosts"),
    ("method", "string", "exact method"),
    ("status", "string", "200 or 2xx"),
    ("path", "string", "URL template substring"),
    (
        "text",
        "string",
        "id, URL, method, content type or body text (FTS)",
    ),
    ("body", "string", "body text (FTS, ≥ 3 chars)"),
    (
        "origin",
        "string",
        "proxy, repeater, intruder, authz, scanner, macro, import, api",
    ),
    ("tag", "string", "exact source tag"),
    ("since", "string", "unix seconds or an age like 10m"),
    (
        "until",
        "string",
        "unix seconds or an age like 10m; upper time bound",
    ),
    ("scope", "string", "in (default view), out or all"),
    (
        "exclude_probes",
        "bool",
        "leave out intruder, authz, sequencer and scanner probes",
    ),
];

fn read_file(path: &str, max: u64) -> Result<Vec<u8>, CallError> {
    let meta = std::fs::metadata(path).map_err(|e| CallError::not_found(format!("{path}: {e}")))?;
    if meta.len() > max {
        return Err(CallError::usage(format!(
            "{path}: {} bytes, more than the {max} allowed",
            meta.len()
        )));
    }
    std::fs::read(path).map_err(|e| CallError::runtime(format!("{path}: {e}")))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    let mut export_opts: Vec<(&str, &str, &str)> = vec![("max", "int", "entries (default 5000)")];
    export_opts.extend_from_slice(PAGE_OPTS);
    r.register(
        FnDesc::new("export.har", Effect::Mutates)
            .doc("Writes the exchanges matching the history.ls filters to a HAR 1.2 file, oldest first (bodies included, base64 when binary). Returns {out, exported, matched, bytes, truncated}.")
            .arg("out", "path", "the .har file to write")
            .returns("map")
            .opts(&export_opts),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("export.har", &v);
                let out = a.req_str("out")?;
                let mut q = page_query(&cx, &a)?;
                q.hosts = a.strings("hosts");
                let opts = HarExportOptions {
                    creator_name: "kage".to_owned(),
                    creator_version: env!("CARGO_PKG_VERSION").to_owned(),
                    max_entries: usize::try_from(a.i64_or("max", 5000)?.clamp(1, 100_000)).unwrap_or(5000),
                    ..HarExportOptions::default()
                };
                let (doc, meta) = cx.d.traffic.export_har(&q, opts).map_err(proxy_err)?;
                let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| CallError::runtime(e.to_string()))?;
                std::fs::write(&out, &bytes).map_err(|e| CallError::runtime(format!("{out}: {e}")))?;
                Ok(json!({"out": out, "exported": meta.exported, "matched": meta.total_matched, "bytes": bytes.len(), "truncated": meta.truncated}))
            })
        },
    );
    r.register(
        FnDesc::new("import.har", Effect::Mutates)
            .doc("Imports a HAR file's entries as exchanges (origin import; duplicates skipped). Returns {imported, skipped, failed, truncated, errors}.")
            .arg("file", "path", "the .har file")
            .returns("map")
            .opts(&[("max", "int", "entries (default 20000)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("import.har", &v);
                let raw = read_file(&a.req_str("file")?, 2 << 30)?;
                let opts = HarImportOptions {
                    max_entries: usize::try_from(a.i64_or("max", 20_000)?.clamp(1, 1_000_000)).unwrap_or(20_000),
                    ..HarImportOptions::default()
                };
                let res = cx.d.traffic.import_har(&raw, opts).map_err(proxy_err)?;
                serde_json::to_value(res).map_err(|e| CallError::runtime(e.to_string()))
            })
        },
    );
    r.register(
        FnDesc::new("import.spec", Effect::Mutates)
            .doc("Imports an API description, OpenAPI 3 or Swagger 2 (JSON or YAML) or a Postman v2 collection: each operation becomes a request-only exchange (origin import) with example values, ready for repeater, intruder or `job start scan`. Returns {format, imported, skipped, failed, truncated, ids, errors}.")
            .arg("file", "path", "the spec or collection")
            .returns("map")
            .opts(&[
                ("base_url", "string", "absolute base URL; overrides the document's servers/host"),
                ("vars", "map", "Postman {{name}} and OpenAPI server variables"),
                ("max", "int", "operations (default 2000)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("import.spec", &v);
                let raw = read_file(&a.req_str("file")?, kage_proxy::MAX_SPEC_BYTES as u64)?;
                let variables: BTreeMap<String, String> = match a.get("vars") {
                    None | Some(Value::Null) => BTreeMap::new(),
                    Some(Value::Object(m)) => m
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_owned)))
                        .collect(),
                    Some(_) => return Err(CallError::usage("vars must be a map of name to value")),
                };
                let opts = SpecImportOptions {
                    base_url: a.str_or("base_url", ""),
                    variables,
                    max_operations: usize::try_from(a.i64_or("max", 0)?.max(0)).unwrap_or(0),
                    allowed_targets: None,
                };
                let res = cx.d.traffic.import_spec(&raw, opts).map_err(proxy_err)?;
                let mut out = serde_json::to_value(&res).map_err(|e| CallError::runtime(e.to_string()))?;
                out["handles"] = json!(res.ids.iter().map(|i| Handle::new(Kind::Exchange, i.clone()).to_string()).collect::<Vec<_>>());
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("export.snippet", Effect::Mutates)
            .doc("A recorded request as code: curl (POSIX shell), python (requests) or http (raw HTTP/1.1). Credentials are kept: the snippet replays the request as recorded.")
            .example("export.snippet(\"<id>\", #{format: \"python\"})")
            .arg("id", "string", "exchange id or handle")
            .returns("map")
            .opts(&[("format", "string", "curl (default), python or http")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("export.snippet", &v);
                let h = Handle::id_of(&a.req_str("id")?, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
                let format: SnippetFormat = a.str_or("format", "curl").parse().map_err(CallError::usage)?;
                let text = cx
                    .d
                    .traffic
                    .export_snippet(&h.id, format)
                    .map_err(proxy_err)?
                    .ok_or_else(|| CallError::not_found(format!("no exchange {}", h.id)))?;
                Ok(json!({"text": text}))
            })
        },
    );
}
