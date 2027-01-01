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

/// Where a pack goes.
pub(crate) enum PackOut {
    /// A project-relative path the caller gave (confined, DR-3).
    Confined(String),
    /// A path kaged chose itself (auto-backups).
    Path(PathBuf),
    /// Returned as base64.
    Inline,
}

/// What a pack holds.
pub(crate) struct ExportSpec {
    pub all: bool,
    pub hosts: Vec<String>,
    pub ids: Vec<String>,
    pub issues: bool,
    pub all_issues: bool,
    pub issue_ids: Vec<i64>,
    pub accounts: Vec<String>,
    /// The passphrase the account secrets are sealed to; `None` leaves them out.
    pub secrets: Option<String>,
    pub scope: bool,
    pub label: String,
}

fn export(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
    let out = match (a.str("out"), a.bool("inline")?) {
        (Some(o), false) => PackOut::Confined(o),
        (None, true) => PackOut::Inline,
        _ => {
            return Err(
                CallError::usage("pack.export needs out PATH or inline=true")
                    .with_hint("pass out: \"site.kpack\" or inline: true"),
            );
        }
    };
    let mut ids: Vec<String> = a.strings("exchanges");
    for i in &mut ids {
        *i = kage_view::Handle::id_of(i, kage_view::Kind::Exchange)
            .map_err(|e| {
                CallError::usage(e.to_string())
                    .with_hint("pass exchange ids or kage://ex/<id> handles from `kage ls`")
            })?
            .id;
    }
    let mut issue_ids: Vec<i64> = Vec::new();
    for raw in a.strings("issue_ids") {
        let h = kage_view::Handle::id_of(&raw, kage_view::Kind::Issue).map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("pass issue ids or kage://iss/<id> handles from `kage issue ls`")
        })?;
        issue_ids.push(h.id.parse().map_err(|_| {
            CallError::usage(format!("bad issue id {raw:?}"))
                .with_hint("list issue ids with `kage issue ls`")
        })?);
    }
    let secrets = a.bool("include_secrets")?;
    let passphrase = a.str("passphrase");
    if secrets && passphrase.as_deref().is_none_or(str::is_empty) {
        return Err(CallError::usage(
            "--include-secrets needs --passphrase (e.g. --passphrase @file or @-)",
        )
        .with_hint("pass passphrase (use @file or @- on the CLI) or drop include_secrets"));
    }
    let all = a.bool("all")?;
    let spec = ExportSpec {
        all,
        hosts: if all { Vec::new() } else { a.strings("hosts") },
        ids,
        issues: a.bool("issues")?,
        all_issues: all,
        issue_ids,
        accounts: a.strings("accounts"),
        secrets: if secrets { passphrase } else { None },
        scope: a.bool("scope")?,
        label: a.str_or("label", ""),
    };
    export_to(&cx.d, &cx.s.id, &spec, &out)
}

/// Writes the pack `spec` describes to `out`; returns {pack, manifest} (Inline: {data}).
/// `session` is named in the vault audit of exported secrets.
pub(crate) fn export_to(
    d: &Daemon,
    session: &str,
    spec: &ExportSpec,
    out: &PackOut,
) -> Result<Value, CallError> {
    let ExportSpec {
        hosts,
        ids,
        accounts,
        ..
    } = spec;
    let tmp = temp_dir(d, "pack")?;
    let result = (|| -> Result<Value, CallError> {
        let mut exchanges = 0;
        if spec.all {
            exchanges += d
                .traffic
                .export_all(&tmp.join("traffic"))
                .map_err(proxy_err)?;
        } else {
            if !hosts.is_empty() {
                exchanges += d
                    .traffic
                    .export_hosts(hosts, &tmp.join("traffic"))
                    .map_err(proxy_err)?;
            }
            if !ids.is_empty() {
                exchanges += d
                    .traffic
                    .export_ids(ids, &tmp.join("traffic-ids"))
                    .map_err(proxy_err)?;
            }
        }
        let issues = if spec.issues || !spec.issue_ids.is_empty() {
            let all = d
                .traffic
                .issues(&IssueQuery {
                    limit: 100_000,
                    ..IssueQuery::default()
                })
                .map_err(proxy_err)?;
            all.into_iter()
                .filter(|i| {
                    spec.issue_ids.contains(&i.id)
                        || (spec.issues
                            && (spec.all_issues
                                || hosts.is_empty()
                                || hosts.iter().any(|h| h.eq_ignore_ascii_case(&i.host))))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut metas = Vec::new();
        let mut secret_parts = Vec::new();
        for name in accounts {
            metas.push(
                d.vault
                    .account_meta(name)
                    .map_err(super::vault::vault_err)?,
            );
            if spec.secrets.is_some() {
                secret_parts.push(
                    d.vault
                        .account_secrets(name)
                        .map_err(super::vault::vault_err)?,
                );
            }
        }
        let scope = spec.scope.then(|| d.scope.file());
        let manifest = json!({
            "kind": "kage-pack",
            "version": PACK_VERSION,
            "id": crate::util::rand_hex(8),
            "created": now(),
            "source": project_name(d),
            "label": spec.label,
            "exchanges": exchanges,
            "issues": issues.len(),
            "accounts": accounts,
            "scope": scope.is_some(),
            "secrets": spec.secrets.is_some(),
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
        if let Some(pass) = &spec.secrets {
            let plain = serde_json::to_vec(&secret_parts).map_err(io)?;
            let sealed = seal_passphrase(pass, &plain).map_err(super::vault::vault_err)?;
            entries.push(("secrets.age", sealed));
        }
        let to_file = |path: PathBuf, f: std::fs::File| -> Result<Value, CallError> {
            let mut z = zip::ZipWriter::new(f);
            fill(&mut z, &manifest, &tmp, &entries)?;
            z.finish().map_err(io)?;
            Ok(json!({"pack": path.display().to_string(), "manifest": manifest}))
        };
        let res = match out {
            PackOut::Confined(o) => {
                let (path, f) = crate::confine::open_confined(d, o, "out", true)?;
                to_file(path, f)?
            }
            PackOut::Path(p) => {
                use std::os::unix::fs::OpenOptionsExt;
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(p)
                    .map_err(io)?;
                // Only remove the file we just created if writing fails; never unlink an
                // existing file when `create_new` failed.
                match to_file(p.clone(), f) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = std::fs::remove_file(p);
                        return Err(e);
                    }
                }
            }
            PackOut::Inline => {
                let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
                fill(&mut z, &manifest, &tmp, &entries)?;
                let buf = z.finish().map_err(io)?.into_inner();
                if buf.len() as u64 > MAX_INLINE_PACK {
                    return Err(CallError::usage(format!(
                        "pack is {} bytes, more than the {MAX_INLINE_PACK} inline limit; use out",
                        buf.len()
                    ))
                    .with_hint("pass out: \"site.kpack\" to write a file instead"));
                }
                json!({"pack": null, "data": STANDARD.encode(buf), "manifest": manifest})
            }
        };
        if spec.secrets.is_some() {
            let _ = d
                .vault
                .audit(session, "pack-export-secrets", &accounts.join(","), true);
        }
        Ok(res)
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

/// Deletes the oldest `kage-*.kpack` files of `dir` beyond the newest `keep`.
pub(crate) fn prune_backups(dir: &Path, keep: usize) -> std::io::Result<usize> {
    let mut packs: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("kage-") && n.ends_with(".kpack"))
        })
        .filter_map(|p| Some((p.metadata().ok()?.modified().ok()?, p)))
        .collect();
    packs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut removed = 0;
    for (_, p) in packs.into_iter().skip(keep) {
        if std::fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Packs every recorded host's exchanges, the issues and the scope rules (no accounts or
/// secrets) to `<project>/backups/kage-<unix>.kpack`, keeps the newest `backup.keep` and emits
/// a `backup` event.
pub(crate) fn backup_now(d: &Daemon) -> Result<PathBuf, CallError> {
    let _backup_guard = d.backup_lock.lock().unwrap_or_else(|e| e.into_inner());
    let res = (|| -> Result<(PathBuf, Value), CallError> {
        let dir = crate::confine::project_root(d).join("backups");
        kage_rpc::paths::create_dir_0700(&dir).map_err(io)?;
        // Pruning deletes packs in it: never through a link out of the project.
        if std::fs::symlink_metadata(&dir)
            .map_err(io)?
            .file_type()
            .is_symlink()
        {
            return Err(CallError::usage(format!(
                "{} is a symbolic link; backups are written to a real directory",
                dir.display()
            ))
            .with_hint("replace the symlink with a real directory"));
        }
        // A second backup within the same second gets a suffix.
        let stamp = now();
        let path = (0..)
            .map(|i| match i {
                0 => dir.join(format!("kage-{stamp}.kpack")),
                i => dir.join(format!("kage-{stamp}-{i}.kpack")),
            })
            .find(|p| !p.exists())
            .unwrap_or_else(|| dir.join(format!("kage-{stamp}.kpack")));
        let spec = ExportSpec {
            all: true,
            hosts: Vec::new(),
            ids: Vec::new(),
            issues: true,
            all_issues: true,
            issue_ids: Vec::new(),
            accounts: Vec::new(),
            secrets: None,
            scope: true,
            label: "auto-backup".to_owned(),
        };
        let out = export_to(d, "", &spec, &PackOut::Path(path.clone()))?;
        let keep = usize::try_from(d.config.get().backup.keep.max(1)).unwrap_or(7);
        prune_backups(&dir, keep).map_err(io)?;
        Ok((path, out["manifest"]["exchanges"].clone()))
    })();
    drop(_backup_guard);
    match &res {
        Ok((path, n)) => d.events.emit(
            "backup",
            "",
            &format!("backup {} ({n} exchanges)", path.display()),
            json!({"out": path, "exchanges": n}),
        ),
        Err(e) => d.events.emit(
            "backup",
            "",
            &format!("backup failed: {}", e.message),
            json!({"error": e.message}),
        ),
    };
    res.map(|(p, _)| p)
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
    let mut z = zip::ZipArchive::new(src).map_err(|e| {
        CallError::usage(format!("not a .kpack: {e}"))
            .with_hint("pass a .kpack archive created by `kage pack export`")
    })?;
    let m: Value =
        serde_json::from_slice(&read_entry(&mut z, "manifest.json")?.ok_or_else(|| {
            CallError::usage("no manifest.json in the pack")
                .with_hint("inspect the file with `kage pack show PATH`")
        })?)
        .map_err(io)?;
    if m["kind"] != "kage-pack" || m["version"].as_i64().unwrap_or(0) > PACK_VERSION {
        return Err(CallError::usage(format!(
            "unsupported pack (kind {}, version {})",
            m["kind"], m["version"]
        ))
        .with_hint("inspect the archive with `kage pack show PATH`"));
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
                return Err(CallError::usage("data: more than the inline pack limit")
                    .with_hint("write the archive to a file and pass file: \"site.kpack\""));
            }
            let raw = STANDARD.decode(b.trim()).map_err(|_| {
                CallError::usage("data: not base64")
                    .with_hint("pass base64 data from `pack.export` with inline=true")
            })?;
            let (z, m) = open_pack(Cursor::new(raw))?;
            import_from(cx, a, z, m)
        }
        _ => Err(CallError::usage("pack.import needs file PATH or data")
            .with_hint("pass file: \"site.kpack\" or base64 data")),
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
            let raw_dedup = s("dedup");
            let dedup = if raw_dedup.is_empty() {
                format!(
                    "pack|{}|{}|{}|{}",
                    s("rule"),
                    s("host"),
                    s("title"),
                    s("exchange")
                )
            } else {
                raw_dedup
            };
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
                dedup,
                cwe: s("cwe"),
                remediation: s("remediation"),
            };
            // Imported packs restore backed-up findings directly without target ScanPolicy drops.
            if let Some(id) = d.traffic.issue_add(&ni).map_err(proxy_err)? {
                let state = s("state").trim().to_ascii_lowercase();
                let state_opt = matches!(
                    state.as_str(),
                    "confirmed" | "false_positive" | "fixed" | "reported"
                )
                .then_some(state.as_str());
                let note = s("note");
                let note_opt = (!note.is_empty()).then_some(note.as_str());
                if state_opt.is_some() || note_opt.is_some() {
                    d.traffic
                        .issue_set(id, state_opt, None, None, note_opt)
                        .map_err(proxy_err)?;
                }
                super::issues::announce(d, id);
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

/// A pack's entry names, without the traffic blobs.
fn entry_names<R: Read + Seek>(z: &zip::ZipArchive<R>) -> Vec<String> {
    z.file_names()
        .filter_map(Result::ok)
        .filter(|n| !n.contains("/blobs/"))
        .map(std::borrow::Cow::into_owned)
        .collect()
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("pack.export", Effect::Mutates)
            .doc("Writes a .kpack archive of exchanges, issues, scope rules and account metadata. Account secrets need include_secrets=true and passphrase (age-encrypted); returns {pack, manifest} (or {pack: null, data, manifest} with inline=true).")
            .example(r#"pack.export("t.kpack", #{hosts: ["t.com"], issues: true, scope: true})"#)
            .opt_arg("out", "path", "destination .kpack path inside the project (omit with inline=true)")
            .returns("map")
            .opts(&[
                ("inline", "bool", "return base64 data instead of writing a file (≤ 16 MiB, default false)"),
                ("all", "bool", "include every recorded exchange, and with issues=true every issue (default false)"),
                ("hosts", "array", "exchanges (and issues when issues=true) of these hosts"),
                ("exchanges", "array", "exchange ids or handles"),
                ("issues", "bool", "include issues (scoped to hosts when given, default false)"),
                ("issue_ids", "array", "specific issue ids or handles"),
                ("accounts", "array", "account names (metadata unless include_secrets=true)"),
                ("scope", "bool", "include scope rules (default false)"),
                ("include_secrets", "bool", "include encrypted account secrets (default false)"),
                ("passphrase", "string", "passphrase for secrets (use @file or @- on the CLI)"),
                ("label", "string", "note stored in the manifest"),
            ]),
        |cx: Cx, v| blocking(cx, move |cx| export(&cx, &Args::new("pack.export", &v))),
    );
    r.register(
        FnDesc::new("pack.backup", Effect::Mutates)
            .doc("Backs up every exchange, issue and scope rule (no accounts or secrets) to <project>/backups/kage-<unix>.kpack. Keeps the newest backup.keep files (kage.toml backup.interval_min runs it automatically); returns {out}.")
            .example(r#"pack.backup().out"#)
            .returns("map"),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let out = backup_now(&cx.d)?;
                Ok(json!({"out": out.display().to_string()}))
            })
        },
    );
    r.register(
        FnDesc::new("pack.import", Effect::Mutates)
            .doc("Imports a .kpack archive without overwriting existing accounts. Adds missing exchanges, new issues, metadata (source pack:<project>), scope rules when scope=true, and secrets with passphrase; returns {source, exchanges, issues, accounts, skipped, scope_rules, note?}.")
            .example(r#"pack.import("t.kpack", #{scope: true})"#)
            .opt_arg("file", "path", ".kpack path inside the project (omit with data)")
            .returns("map")
            .opts(&[
                ("data", "string", "base64 archive from pack.export inline (≤ 16 MiB)"),
                ("passphrase", "string", "passphrase to decrypt secrets.age"),
                ("scope", "bool", "merge the pack's scope rules (default false)"),
            ]),
        |cx: Cx, v| blocking(cx, move |cx| import(&cx, &Args::new("pack.import", &v))),
    );
    r.register(
        FnDesc::new("pack.show", Effect::Reads)
            .doc("Shows a .kpack archive's manifest and entry names without importing. Returns {manifest, entries}; manifest.secrets tells whether pack.import needs a passphrase.")
            .example(r#"pack.show("t.kpack").manifest"#)
            .opt_arg("file", "path", ".kpack path inside the project (omit with data)")
            .opts(&[("data", "string", "base64 archive instead of file (≤ 16 MiB)")])
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("pack.show", &v);
                match (a.str("file"), a.str("data")) {
                    (Some(f), None) => {
                        let (z, m) = open_pack(crate::confine::open_confined(&cx.d, &f, "file", false)?.1)?;
                        Ok(json!({"manifest": m, "entries": entry_names(&z)}))
                    }
                    (None, Some(data)) => {
                        let raw = STANDARD.decode(data.trim()).map_err(|_| {
                            CallError::usage("data is not base64")
                                .with_hint("pass valid base64 from `pack.export` with inline=true")
                        })?;
                        if raw.len() as u64 > MAX_INLINE_PACK {
                            return Err(CallError::usage(format!("data: at most {MAX_INLINE_PACK} bytes"))
                                .with_hint("write the archive to a file and pass file: \"site.kpack\""));
                        }
                        let (z, m) = open_pack(Cursor::new(raw))?;
                        Ok(json!({"manifest": m, "entries": entry_names(&z)}))
                    }
                    _ => Err(CallError::usage("pass file or data")
                        .with_hint("pass file: \"site.kpack\" or base64 data")),
                }
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_the_newest_backups() {
        let dir = std::env::temp_dir().join(format!("kage-backups-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let t0 = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for i in 0..4u64 {
            let p = dir.join(format!("kage-{i}.kpack"));
            std::fs::write(&p, b"x").expect("write");
            let f = std::fs::File::options().write(true).open(&p).expect("open");
            f.set_modified(t0 + std::time::Duration::from_secs(i))
                .expect("mtime");
        }
        std::fs::write(dir.join("notes.txt"), b"keep me").expect("write");
        assert_eq!(prune_backups(&dir, 2).expect("prune"), 2);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .expect("read")
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        left.sort();
        assert_eq!(left, ["kage-2.kpack", "kage-3.kpack", "notes.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn export_all_and_backup_keep_every_exchange_and_hostless_issues() {
        let td = super::super::jobs::tests::TestDaemon::new("pack-export");
        td.record_exchange("GET", "https://a.test/1", kage_proxy::origin::PROXY);
        td.record_exchange("GET", "https://b.test/2", kage_proxy::origin::PROXY);

        // Manual hostless finding + finding on host without exchanges + triaged finding.
        let manual_id =
            td.d.traffic
                .issue_add(&NewIssue {
                    source: "agent".into(),
                    rule: "agent".into(),
                    severity: "medium".into(),
                    confidence: "firm".into(),
                    title: "Manual finding".into(),
                    dedup: "agent||Manual finding".into(),
                    ..NewIssue::default()
                })
                .expect("add manual")
                .expect("id");
        let _orphan_host =
            td.d.traffic
                .issue_add(&NewIssue {
                    source: "active".into(),
                    rule: "sqli".into(),
                    severity: "high".into(),
                    confidence: "firm".into(),
                    title: "Orphan host issue".into(),
                    host: "c.test".into(),
                    dedup: "active|sqli|c.test|GET|/x|Orphan host issue".into(),
                    ..NewIssue::default()
                })
                .expect("add orphan")
                .expect("id");
        let triaged_id =
            td.d.traffic
                .issue_add(&NewIssue {
                    source: "active".into(),
                    rule: "sqli".into(),
                    severity: "high".into(),
                    confidence: "firm".into(),
                    title: "SQLi".into(),
                    host: "a.test".into(),
                    dedup: "active|sqli|a.test|GET|/1|SQLi".into(),
                    ..NewIssue::default()
                })
                .expect("add triaged")
                .expect("id");
        td.d.traffic
            .issue_set(triaged_id, Some("confirmed"), None, None, Some("verified"))
            .expect("triage");

        // pack.export with all=true exports every exchange and every issue.
        let out = export(
            &td.cx,
            &Args::new(
                "pack.export",
                &json!({"inline": true, "all": true, "issues": true}),
            ),
        )
        .expect("export all");
        assert_eq!(out["manifest"]["exchanges"], json!(2));
        assert_eq!(out["manifest"]["issues"], json!(3));

        // pack.export with hosts + explicit issue_ids keeps requested hostless issue_id.
        let out_ids = export(
            &td.cx,
            &Args::new(
                "pack.export",
                &json!({"inline": true, "hosts": ["a.test"], "issue_ids": [manual_id.to_string()]}),
            ),
        )
        .expect("export explicit issue_id");
        assert_eq!(out_ids["manifest"]["exchanges"], json!(1));
        assert_eq!(out_ids["manifest"]["issues"], json!(1));

        // backup_now packs every exchange and every issue (including hostless and orphan host).
        let backup_path = backup_now(&td.d).expect("backup_now");
        let (_, manifest) =
            open_pack(std::fs::File::open(&backup_path).expect("open")).expect("pack");
        assert_eq!(manifest["exchanges"], json!(2));
        assert_eq!(manifest["issues"], json!(3));
    }

    #[tokio::test]
    async fn pack_import_preserves_dedup_state_note_announces_and_bypasses_policy() {
        let src = super::super::jobs::tests::TestDaemon::new("pack-src");
        let id = src
            .d
            .traffic
            .issue_add(&NewIssue {
                source: "active".into(),
                rule: "sqli".into(),
                severity: "high".into(),
                confidence: "firm".into(),
                title: "SQLi".into(),
                host: "a.test".into(),
                url: "https://a.test/1".into(),
                dedup: "active|sqli|a.test|GET|/1|SQLi".into(),
                ..NewIssue::default()
            })
            .expect("add")
            .expect("id");
        src.d
            .traffic
            .issue_set(id, Some("confirmed"), None, None, Some("triage note"))
            .expect("triage");
        let exported = export(
            &src.cx,
            &Args::new("pack.export", &json!({"inline": true, "issues": true})),
        )
        .expect("export");
        let data = exported["data"].as_str().expect("data").to_owned();

        // Re-importing into the same project must NOT duplicate the existing issue.
        let dup_rep =
            import(&src.cx, &Args::new("pack.import", &json!({"data": &data}))).expect("re-import");
        assert_eq!(dup_rep["issues"], json!(0));
        assert_eq!(
            src.d.traffic.issues(&IssueQuery::default()).unwrap().len(),
            1
        );

        // Importing into a target with `sqli` disabled still restores the finding, its dedup key,
        // triage state/note, and announces an `issue` event.
        let dst = super::super::jobs::tests::TestDaemon::new("pack-dst");
        let mut cfg = dst.d.config.get().scan.policy;
        cfg.disabled.push("sqli".to_owned());
        *dst.d.passive.policy.write().unwrap() =
            std::sync::Arc::new(kage_scan::policy::ScanPolicy::build(&cfg).unwrap());
        let mut rx = dst.d.events.subscribe();

        let rep = import(&dst.cx, &Args::new("pack.import", &json!({"data": &data})))
            .expect("import dst");
        assert_eq!(rep["issues"], json!(1));
        let rows = dst.d.traffic.issues(&IssueQuery::default()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dedup, "active|sqli|a.test|GET|/1|SQLi");
        assert_eq!(rows[0].state, "confirmed");
        assert_eq!(rows[0].note, "triage note");
        let ev = rx.try_recv().expect("issue event announced");
        assert_eq!(ev.kind, "issue");
    }

    #[tokio::test]
    async fn pack_out_path_never_deletes_existing_file_on_create_new_failure() {
        let td = super::super::jobs::tests::TestDaemon::new("pack-no-unlink");
        let existing = td.dir.join("existing.kpack");
        std::fs::write(&existing, b"keep-existing").expect("write sentinel");
        let spec = ExportSpec {
            all: true,
            hosts: Vec::new(),
            ids: Vec::new(),
            issues: true,
            all_issues: true,
            issue_ids: Vec::new(),
            accounts: Vec::new(),
            secrets: None,
            scope: false,
            label: "test".into(),
        };
        let err = export_to(&td.d, "", &spec, &PackOut::Path(existing.clone()))
            .expect_err("create_new must fail on existing file");
        assert!(err.message.contains("pack:"), "{}", err.message);
        assert_eq!(
            std::fs::read(&existing).expect("existing file must remain untouched"),
            b"keep-existing"
        );
    }
}
