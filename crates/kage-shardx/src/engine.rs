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

use crate::runtime::{Runtime, SDK_VERSION, version_lt};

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
                version: self.runtime.installed_chromium_version(),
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
        Box::pin(self.runtime.sync(force))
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
    use super::*;

    #[test]
    fn sdk_gate_compares_numerically() {
        assert!(version_lt("2.1.8", "2.1.10"));
        assert!(!version_lt("2.1.8", "2.1.8"));
        // Parity with runtime::version_lt: trailing zeroes and pre-release separators.
        assert!(!version_lt("2.1.8", "2.1.8.0"));
        assert!(!version_lt("2.1.8.0", "2.1.8"));
        assert!(version_lt("2.1.8", "2.1.9-rc1"));
        assert!(!version_lt("2.1.9-rc1", "2.1.8"));
        assert!(
            provider(
                "self-built",
                Arc::new(
                    crate::Runtime::new(Some(std::env::temp_dir().join("ksx-t")), None, None)
                        .unwrap()
                )
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn resolve_reads_installed_version_from_manifest_on_disk() {
        let dir =
            std::env::temp_dir().join(format!("shardx-engine-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rt = Arc::new(Runtime::new(Some(dir.clone()), None, None).unwrap());
        let cdn = ShardXCdn {
            runtime: Arc::clone(&rt),
        };

        // Nothing installed yet -> reports pinned CHROMIUM_VERSION.
        let before = cdn.resolve(false).await.unwrap();
        assert!(!before.installed);
        assert_eq!(before.version, crate::CHROMIUM_VERSION);

        // Place binary + manifest.json on disk without calling install() or use_installed().
        let bin = rt.binary_path();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "bin").unwrap();
        std::fs::write(
            rt.manifest_path(),
            serde_json::json!({ "installed_chromium_version": "161.0.9999.1" }).to_string(),
        )
        .unwrap();

        let installed = cdn.resolve(false).await.unwrap();
        assert!(installed.installed);
        assert_eq!(installed.version, "161.0.9999.1");

        // External manifest update is reflected on the next resolve().
        std::fs::write(
            rt.manifest_path(),
            serde_json::json!({ "installed_chromium_version": "162.0.1000.2" }).to_string(),
        )
        .unwrap();
        let updated = cdn.resolve(false).await.unwrap();
        assert_eq!(updated.version, "162.0.1000.2");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
