//! Project links (`<data>/links.toml`): other projects whose data `kage --project NAME …` and
//! `kage://@NAME/…` handles read through that project's own kaged, in a read-only session.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kage_rpc::{RpcError, exit};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::output::{self, Fmt};

#[derive(Debug, Default, Serialize, Deserialize)]
struct LinksFile {
    #[serde(default)]
    links: BTreeMap<String, PathBuf>,
}

fn file(data: &Path) -> PathBuf {
    data.join("links.toml")
}

fn load(data: &Path) -> LinksFile {
    std::fs::read_to_string(file(data))
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

fn save(data: &Path, l: &LinksFile) -> Result<(), RpcError> {
    let raw =
        toml::to_string_pretty(l).map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
    kage_rpc::paths::write_atomic_0600(&file(data), raw.as_bytes())
        .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))
}

/// The data directory of linked project `name`.
pub(crate) fn resolve(data: &Path, name: &str) -> Result<PathBuf, RpcError> {
    let l = load(data);
    let p = l.links.get(name).cloned().ok_or_else(|| {
        RpcError::new(
            "not_found",
            format!("no project link {name:?}"),
            exit::NOT_FOUND,
        )
        .with_hint("kage link add PATH --as NAME; kage link ls")
    })?;
    if !p.is_dir() {
        return Err(RpcError::new(
            "not_found",
            format!("link {name} points to a missing directory {}", p.display()),
            exit::NOT_FOUND,
        )
        .with_hint(format!("kage link rm {name}, then add it again")));
    }
    Ok(p)
}

#[derive(clap::Subcommand)]
pub(crate) enum LinkCmd {
    /// Link another project's data directory (its kage-data/ or its parent).
    Add {
        path: PathBuf,
        #[arg(long = "as")]
        name: String,
    },
    Ls,
    Rm {
        name: String,
    },
}

pub(crate) fn run(fmt: Fmt, data: &Path, cmd: LinkCmd) -> Result<u8, RpcError> {
    let mut l = load(data);
    match cmd {
        LinkCmd::Add { path, name } => {
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(RpcError::new(
                    "usage",
                    "link names use letters, digits, - _ .",
                    exit::USAGE,
                ));
            }
            let mut p = std::fs::canonicalize(&path).map_err(|e| {
                RpcError::new("usage", format!("{}: {e}", path.display()), exit::USAGE)
            })?;
            if p.join("kage-data").is_dir() {
                p = p.join("kage-data");
            }
            if !p.join("_index").is_dir() && !p.join("_kaged").is_dir() {
                return Err(RpcError::new(
                    "usage",
                    format!("{} is not a kage data directory", p.display()),
                    exit::USAGE,
                ));
            }
            if std::fs::canonicalize(data).ok().as_deref() == Some(p.as_path()) {
                return Err(RpcError::new("usage", "that is this project", exit::USAGE));
            }
            l.links.insert(name.clone(), p.clone());
            save(data, &l)?;
            output::value(fmt, &json!({"link": name, "data": p}));
        }
        LinkCmd::Ls => {
            let items: Vec<_> = l
                .links
                .iter()
                .map(|(n, p)| json!({"name": n, "data": p, "ok": p.is_dir()}))
                .collect();
            output::page(
                fmt,
                &json!({"items": items, "meta": {"total": items.len()}}),
                &[("name", "NAME"), ("data", "DATA"), ("ok", "OK")],
            );
        }
        LinkCmd::Rm { name } => {
            if l.links.remove(&name).is_none() {
                return Err(RpcError::new(
                    "not_found",
                    format!("no project link {name:?}"),
                    exit::NOT_FOUND,
                ));
            }
            save(data, &l)?;
            output::value(fmt, &json!({"removed": name}));
        }
    }
    Ok(exit::OK)
}
