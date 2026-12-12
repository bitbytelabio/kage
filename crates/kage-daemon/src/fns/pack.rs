//! `pack.*`: `.kpack` files that copy information between projects (§6.6 O1): exchanges (the
//! archive format), issues, scope rules and account metadata; secret material only with
//! `include_secrets`, age-encrypted to a passphrase.

use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use kage_proxy::{IssueQuery, NewIssue};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_vault::bundle::{AccountMeta, AccountSecrets, open_passphrase, seal_passphrase};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::{Cx, Daemon};
use crate::scope::RuleList;
use crate::util::{now, proxy_err};

const PACK_VERSION: i64 = 1;
/// Largest uncompressed entry and total a pack may unpack to (zip bombs).
const MAX_ENTRY: u64 = 512 << 20;
const MAX_TOTAL: u64 = 4 << 30;
/// Largest pack `pack.export inline` returns and `pack.import data` takes.
const MAX_INLINE_PACK: u64 = 16 << 20;

fn io(e: impl std::fmt::Display) -> CallError {
    CallError::runtime(format!("pack: {e}"))
}

fn project_name(d: &Daemon) -> String {
    d.paths
        .data
        .parent()
        .and_then(|p| p.file_name())
        .map_or_else(
            || "project".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        )
}

fn temp_dir(d: &Daemon, what: &str) -> Result<PathBuf, CallError> {
    let mut nonce = [0u8; 8];
    let _ = getrandom::fill(&mut nonce);
    let dir = d.paths.dir.join("tmp").join(format!(
        "{what}-{}-{}",
        crate::util::now_millis(),
        hex::encode(nonce)
    ));
    std::fs::create_dir_all(&dir).map_err(io)?;
    Ok(dir)
}

fn zip_dir<W: Write + Seek>(
    z: &mut zip::ZipWriter<W>,
    base: &Path,
    prefix: &str,
) -> Result<(), CallError> {
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o600);
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).map_err(io)? {
            let p = e.map_err(io)?.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(base)
                .map_err(io)?
                .to_string_lossy()
                .replace('\\', "/");
            z.start_file(format!("{prefix}/{rel}"), opts).map_err(io)?;
            z.write_all(&std::fs::read(&p).map_err(io)?).map_err(io)?;
        }
    }
    Ok(())
}

fn put<W: Write + Seek>(
    z: &mut zip::ZipWriter<W>,
    name: &str,
    data: &[u8],
) -> Result<(), CallError> {
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o600);
    z.start_file(name, opts).map_err(io)?;
    z.write_all(data).map_err(io)
}

/// Writes a pack's entries: the manifest, the exported traffic under `tmp`, then `entries`.
fn fill<W: Write + Seek>(
    z: &mut zip::ZipWriter<W>,
    manifest: &Value,
    tmp: &Path,
    entries: &[(&str, Vec<u8>)],
) -> Result<(), CallError> {
    put(
        z,
        "manifest.json",
        serde_json::to_string_pretty(manifest)
            .map_err(io)?
            .as_bytes(),
    )?;
    for dir in ["traffic", "traffic-ids"] {
        if tmp.join(dir).is_dir() {
            zip_dir(z, &tmp.join(dir), dir)?;
        }
    }
    for (name, data) in entries {
        put(z, name, data)?;
    }
    Ok(())
}

fn export(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
    let out = match (a.str("out"), a.bool("inline")?) {
        (Some(o), false) => Some(o),
        (None, true) => None,
        _ => {
            return Err(CallError::usage(
                "pack.export needs out PATH or inline=true",
            ));
        }
    };
    let d = &cx.d;
    let hosts = a.strings("hosts");
    let mut ids: Vec<String> = a.strings("exchanges");
    for i in &mut ids {
        *i = kage_view::Handle::id_of(i, kage_view::Kind::Exchange)
            .map_err(|e| CallError::usage(e.to_string()))?
            .id;
    }
    let accounts = a.strings("accounts");
    let secrets = a.bool("include_secrets")?;
    let passphrase = a.str("passphrase");
    if secrets && passphrase.as_deref().is_none_or(str::is_empty) {
        return Err(CallError::usage(
            "--include-secrets needs --passphrase (e.g. --passphrase @file or @-)",
        ));
    }
    let tmp = temp_dir(d, "pack")?;
    let result = (|| -> Result<Value, CallError> {
        let mut exchanges = 0;
        if !hosts.is_empty() {
            exchanges += d
                .traffic
                .export_hosts(&hosts, &tmp.join("traffic"))
                .map_err(proxy_err)?;
        }
        if !ids.is_empty() {
            exchanges += d
                .traffic
                .export_ids(&ids, &tmp.join("traffic-ids"))
                .map_err(proxy_err)?;
        }
        let issues = if a.bool("issues")? || !a.strings("issue_ids").is_empty() {
            let mut wanted: Vec<i64> = Vec::new();
            for raw in a.strings("issue_ids") {
                let h = kage_view::Handle::id_of(&raw, kage_view::Kind::Issue)
                    .map_err(|e| CallError::usage(e.to_string()))?;
                wanted.push(
                    h.id.parse()
                        .map_err(|_| CallError::usage(format!("bad issue id {raw:?}")))?,
                );
            }
            let all = d
                .traffic
                .issues(&IssueQuery {
                    limit: 100_000,
                    ..IssueQuery::default()
                })
                .map_err(proxy_err)?;
            all.into_iter()
                .filter(|i| wanted.is_empty() || wanted.contains(&i.id))
                .filter(|i| {
                    hosts.is_empty() || hosts.iter().any(|h| h.eq_ignore_ascii_case(&i.host))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut metas = Vec::new();
        let mut secret_parts = Vec::new();
        for name in &accounts {
            metas.push(
                d.vault
                    .account_meta(name)
                    .map_err(super::vault::vault_err)?,
            );
            if secrets {
                secret_parts.push(
                    d.vault
                        .account_secrets(name)
                        .map_err(super::vault::vault_err)?,
                );
            }
        }
        let scope = a.bool("scope")?.then(|| d.scope.file());
        let manifest = json!({
            "kind": "kage-pack",
            "version": PACK_VERSION,
            "id": crate::util::rand_hex(8),
            "created": now(),
            "source": project_name(d),
            "label": a.str_or("label", ""),
            "exchanges": exchanges,
            "issues": issues.len(),
            "accounts": accounts,
            "scope": scope.is_some(),
            "secrets": secrets,
        });
        let mut entries: Vec<(&str, Vec<u8>)> = Vec::new();
        if !issues.is_empty() {
            entries.push(("issues.json", serde_json::to_vec(&issues).map_err(io)?));
        }
        if let Some(s) = &scope {
            entries.push(("scope.json", serde_json::to_vec(s).map_err(io)?));
        }
        if !metas.is_empty() {
            entries.push(("accounts.json", serde_json::to_vec(&metas).map_err(io)?));
        }
        if secrets {
            let plain = serde_json::to_vec(&secret_parts).map_err(io)?;
            let sealed = seal_passphrase(passphrase.as_deref().unwrap_or_default(), &plain)
                .map_err(super::vault::vault_err)?;
            entries.push(("secrets.age", sealed));
        }
        let res = match &out {
            Some(o) => {
                let (path, f) = crate::confine::open_confined(d, o, "out", true)?;
                let mut z = zip::ZipWriter::new(f);
                fill(&mut z, &manifest, &tmp, &entries)?;
                z.finish().map_err(io)?;
                json!({"pack": path.display().to_string(), "manifest": manifest})
            }
            None => {
                let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
                fill(&mut z, &manifest, &tmp, &entries)?;
                let buf = z.finish().map_err(io)?.into_inner();
                if buf.len() as u64 > MAX_INLINE_PACK {
                    return Err(CallError::usage(format!(
                        "pack is {} bytes, more than the {MAX_INLINE_PACK} inline limit; use out",
                        buf.len()
                    )));
                }
                json!({"pack": null, "data": STANDARD.encode(buf), "manifest": manifest})
            }
        };
        if secrets {
            let _ = d
                .vault
                .audit(&cx.s.id, "pack-export-secrets", &accounts.join(","), true);
        }
        Ok(res)
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

/// Reads a whole entry, refusing one larger than [`MAX_ENTRY`] once inflated.
fn read_capped(f: &mut impl std::io::Read, declared: u64) -> Result<Vec<u8>, CallError> {
    if declared > MAX_ENTRY {
        return Err(CallError::usage(format!(
            "pack entry of {declared} bytes exceeds {MAX_ENTRY}"
        )));
    }
    let mut b = Vec::new();
    f.take(MAX_ENTRY + 1).read_to_end(&mut b).map_err(io)?;
    if b.len() as u64 > MAX_ENTRY {
        return Err(CallError::usage("pack entry inflates past its limit"));
    }
    Ok(b)
}

fn read_entry<R: Read + Seek>(
    z: &mut zip::ZipArchive<R>,
    name: &str,
) -> Result<Option<Vec<u8>>, CallError> {
    match z.by_name(name) {
        Ok(mut f) => {
            let size = f.size();
            Ok(Some(read_capped(&mut f, size)?))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(io(e)),
    }
}

fn open_pack<R: Read + Seek>(src: R) -> Result<(zip::ZipArchive<R>, Value), CallError> {
    let mut z =
        zip::ZipArchive::new(src).map_err(|e| CallError::usage(format!("not a .kpack: {e}")))?;
    let m: Value = serde_json::from_slice(
        &read_entry(&mut z, "manifest.json")?
            .ok_or_else(|| CallError::usage("no manifest.json in the pack"))?,
    )
    .map_err(io)?;
    if m["kind"] != "kage-pack" || m["version"].as_i64().unwrap_or(0) > PACK_VERSION {
        return Err(CallError::usage(format!(
            "unsupported pack (kind {}, version {})",
            m["kind"], m["version"]
        )));
    }
    Ok((z, m))
}

fn import(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
    match (a.str("file"), a.str("data")) {
        (Some(f), None) => {
            let (z, m) = open_pack(crate::confine::open_confined(&cx.d, &f, "file", false)?.1)?;
            import_from(cx, a, z, m)
        }
        (None, Some(b)) => {
            if b.len() as u64 > MAX_INLINE_PACK / 3 * 4 + 4 {
                return Err(CallError::usage("data: more than the inline pack limit"));
            }
            let raw = STANDARD
                .decode(b.trim())
                .map_err(|_| CallError::usage("data: not base64"))?;
            let (z, m) = open_pack(Cursor::new(raw))?;
            import_from(cx, a, z, m)
        }
        _ => Err(CallError::usage("pack.import needs file PATH or data")),
    }
}

fn import_from<R: Read + Seek>(
    cx: &Cx,
    a: &Args<'_>,
    mut z: zip::ZipArchive<R>,
    m: Value,
) -> Result<Value, CallError> {
    let d = &cx.d;
    // The pack id is part of the source: only the same pack may add secrets later.
    let source = format!(
        "pack:{}:{}",
        m["source"].as_str().unwrap_or("?"),
        m["id"].as_str().unwrap_or("?")
    );
    // Secrets open first: a wrong passphrase must leave the project untouched.
    let secrets: Option<Vec<AccountSecrets>> =
        match (read_entry(&mut z, "secrets.age")?, a.str("passphrase")) {
            (Some(sealed), Some(p)) => Some(
                serde_json::from_slice(
                    &open_passphrase(&p, &sealed).map_err(super::vault::vault_err)?,
                )
                .map_err(io)?,
            ),
            _ => None,
        };
    let secrets_unread = secrets.is_none() && m["secrets"].as_bool() == Some(true);
    let mut report = json!({"source": m["source"], "exchanges": 0, "issues": 0, "accounts": [], "skipped": [], "scope_rules": 0});
    // Traffic: extract each archive directory and import the missing ids.
    let tmp = temp_dir(d, "unpack")?;
    let res = (|| -> Result<(), CallError> {
        let mut total = 0u64;
        for i in 0..z.len() {
            let mut f = z.by_index(i).map_err(io)?;
            // Directory entries (archives made by `zip -r`): the files under them make the
            // directories.
            if f.is_dir() {
                continue;
            }
            let Some(rel) = f.enclosed_name() else {
                continue;
            };
            let top = rel
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .unwrap_or_default();
            if top != "traffic" && top != "traffic-ids" {
                continue;
            }
            let dest = tmp.join(&rel);
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p).map_err(io)?;
            }
            let size = f.size();
            let b = read_capped(&mut f, size)?;
            total += b.len() as u64;
            if total > MAX_TOTAL {
                return Err(CallError::usage("pack unpacks past 4 GiB"));
            }
            std::fs::write(&dest, b).map_err(io)?;
        }
        let mut n = 0;
        for dir in ["traffic", "traffic-ids"] {
            if tmp.join(dir).join("traffic.json").is_file() {
                n += d
                    .traffic
                    .import_archive(&tmp.join(dir))
                    .map_err(proxy_err)?;
            }
        }
        report["exchanges"] = json!(n);
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    res?;
    if let Some(raw) = read_entry(&mut z, "issues.json")? {
        let rows: Vec<Value> = serde_json::from_slice(&raw).map_err(io)?;
        let mut n = 0;
        for r in rows {
            let s = |k: &str| r[k].as_str().unwrap_or_default().to_owned();
            let ni = NewIssue {
                source: s("source"),
                rule: s("rule"),
                severity: s("severity"),
                confidence: s("confidence"),
                title: s("title"),
                host: s("host"),
                url: s("url"),
                exchange: s("exchange"),
                evidence: s("evidence"),
                detail: format!("{}\n[imported from {source}]", s("detail"))
                    .trim()
                    .to_owned(),
                session: cx.s.id.clone(),
                dedup: format!(
                    "pack|{}|{}|{}|{}",
                    s("rule"),
                    s("host"),
                    s("title"),
                    s("exchange")
                ),
                cwe: s("cwe"),
                remediation: s("remediation"),
            };
            if let Ok(Some(_)) = super::issues::file(d, ni) {
                n += 1;
            }
        }
        report["issues"] = json!(n);
    }
    if let Some(raw) = read_entry(&mut z, "scope.json")?
        && a.bool("scope")?
    {
        let f: kage_scope::ScopeFile = serde_json::from_slice(&raw).map_err(io)?;
        let mut n = 0;
        for r in &f.include {
            d.scope.edit(RuleList::Include, r, true, &cx.s.id)?;
            n += 1;
        }
        for r in &f.exclude {
            d.scope.edit(RuleList::Exclude, r, true, &cx.s.id)?;
            n += 1;
        }
        report["scope_rules"] = json!(n);
    }
    if let Some(raw) = read_entry(&mut z, "accounts.json")? {
        let metas: Vec<AccountMeta> = serde_json::from_slice(&raw).map_err(io)?;
        if secrets_unread {
            report["note"] = json!(
                "the pack carries secrets: pass --passphrase to import them (metadata imported only)"
            );
        }
        let mut done = Vec::new();
        let mut skipped = Vec::new();
        for m in &metas {
            let sec = secrets
                .as_ref()
                .and_then(|s| s.iter().find(|x| x.account == m.account.name));
            if d.vault
                .restore_account(m, sec, &source)
                .map_err(super::vault::vault_err)?
            {
                done.push(m.account.name.clone());
            } else {
                skipped.push(format!("{}: exists", m.account.name));
            }
        }
        if secrets.is_some() {
            let _ = d
                .vault
                .audit(&cx.s.id, "pack-import-secrets", &done.join(","), false);
        }
        report["accounts"] = json!(done);
        report["skipped"] = json!(skipped);
    }
    Ok(report)
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("pack.export", Effect::Mutates)
            .doc("Writes a .kpack: exchanges (by host and/or id), issues, scope rules and account metadata. Secret material (passwords, seeds, passkey keys, recovery codes) only with include_secrets, age-encrypted to `passphrase` (use @file or @- to keep it off the command line).")
            .opt_arg("out", "path", "the .kpack file to write (inside the project)")
            .returns("map")
            .opts(&[
                ("inline", "bool", "return the pack as base64 `data` instead of writing a file (≤ 16 MiB)"),
                ("hosts", "array", "exchanges of these hosts"),
                ("exchanges", "array", "exchange ids"),
                ("issues", "bool", "all issues (of `hosts` when given)"),
                ("issue_ids", "array", "these issues"),
                ("accounts", "array", "account names"),
                ("scope", "bool", "the scope rules"),
                ("include_secrets", "bool", "account secrets, encrypted"),
                ("passphrase", "string", "passphrase for the secrets"),
                ("label", "string", "a note in the manifest"),
            ]),
        |cx: Cx, v| blocking(cx, move |cx| export(&cx, &Args::new("pack.export", &v))),
    );
    r.register(
        FnDesc::new("pack.import", Effect::Mutates)
            .doc("Imports a .kpack: missing exchanges, new issues, accounts that do not exist yet (never overwritten; source pack:<project>), scope rules with `scope`, and secrets with the pack's `passphrase`.")
            .opt_arg("file", "path", ".kpack file (inside the project)")
            .returns("map")
            .opts(&[("data", "string", "the pack as base64 (pack.export inline)"), ("passphrase", "string", "passphrase of the secrets"), ("scope", "bool", "merge the pack's scope rules")]),
        |cx: Cx, v| blocking(cx, move |cx| import(&cx, &Args::new("pack.import", &v))),
    );
    r.register(
        FnDesc::new("pack.show", Effect::Reads)
            .doc("A .kpack's manifest and entries, without importing.")
            .arg("file", "path", ".kpack file (inside the project)")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("pack.show", &v);
                let (z, m) = open_pack(
                    crate::confine::open_confined(&cx.d, &a.req_str("file")?, "file", false)?.1,
                )?;
                let entries: Vec<String> = z
                    .file_names()
                    .filter_map(Result::ok)
                    .filter(|n| !n.contains("/blobs/"))
                    .map(|n| n.into_owned())
                    .collect();
                Ok(json!({"manifest": m, "entries": entries}))
            })
        },
    );
}
