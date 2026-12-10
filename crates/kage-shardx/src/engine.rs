//! [kage-shardx] The engine-provider seam: what `kage-browser` needs from an engine
//! (identity, version, binary, install) without knowing where it comes from. The only
//! implementation today is [`ShardXCdn`], ProxyShard's CDN build; a self-built engine is a
//! second implementation with no change to callers.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use serde::Serialize;

use crate::runtime::{Runtime, SDK_VERSION};

/// A boxed future of the provider methods.
pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What an engine is and where it stands.
#[derive(Debug, Clone, Serialize)]
pub struct EngineInfo {
    /// Provider id (`shardx-cdn`).
    pub id: &'static str,
    /// Chromium version on disk (or the SDK's pinned one when nothing is installed).
    pub version: String,
    pub binary: PathBuf,
    pub installed: bool,
    /// This SDK's version (engine builds name the oldest SDK they accept).
    pub sdk_version: &'static str,
    /// The CDN's current build and the SDK it needs; None offline or unasked.
    pub remote_version: Option<String>,
    pub remote_min_sdk: Option<String>,
    /// The CDN build needs a newer SDK: sync the fork (UPSTREAM.md). An installed engine keeps
    /// running; fresh installs are refused.
    pub sync_needed: bool,
}

/// An engine source.
pub trait EngineProvider: Send + Sync {
    fn id(&self) -> &'static str;
    /// The engine's state; `remote` also asks the source what it offers.
    fn resolve(&self, remote: bool) -> BoxFut<'_, Result<EngineInfo>>;
    /// Installs (or with `force`, reinstalls) the engine and its fingerprint library.
    fn install(&self, force: bool) -> BoxFut<'_, Result<()>>;
}

/// ProxyShard's CDN engine (`CHROMIUM_VERSION`), as upstream ships it.
pub struct ShardXCdn {
    pub runtime: Arc<Runtime>,
}

fn version_lt(a: &str, b: &str) -> bool {
    let parse = |s: &str| {
        s.split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    parse(a) < parse(b)
}

impl EngineProvider for ShardXCdn {
    fn id(&self) -> &'static str {
        "shardx-cdn"
    }

    fn resolve(&self, remote: bool) -> BoxFut<'_, Result<EngineInfo>> {
        Box::pin(async move {
            let (remote_version, remote_min_sdk) = if remote {
                self.runtime.remote_versions().await
            } else {
                (None, None)
            };
            Ok(EngineInfo {
                id: self.id(),
                version: self.runtime.chromium_version(),
                binary: self.runtime.binary_path(),
                installed: self.runtime.installed(),
                sdk_version: SDK_VERSION,
                sync_needed: remote_min_sdk
                    .as_deref()
                    .is_some_and(|m| version_lt(SDK_VERSION, m)),
                remote_version,
                remote_min_sdk,
            })
        })
    }

    fn install(&self, force: bool) -> BoxFut<'_, Result<()>> {
        Box::pin(self.runtime.install(force))
    }
}

/// The provider named by `browser.engine`.
pub fn provider(name: &str, runtime: Arc<Runtime>) -> Result<Box<dyn EngineProvider>> {
    match name {
        "" | "shardx-cdn" => Ok(Box::new(ShardXCdn { runtime })),
        other => Err(anyhow!(
            "unknown browser engine {other:?} (known: shardx-cdn)"
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sdk_gate_compares_numerically() {
        assert!(super::version_lt("2.1.8", "2.1.10"));
        assert!(!super::version_lt("2.1.8", "2.1.8"));
        assert!(
            super::provider(
                "self-built",
                std::sync::Arc::new(
                    crate::Runtime::new(Some(std::env::temp_dir().join("ksx-t")), None, None)
                        .unwrap()
                )
            )
            .is_err()
        );
    }
}
