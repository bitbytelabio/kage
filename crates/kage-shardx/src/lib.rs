//! # ShardX Rust SDK
//!
//! Self-contained SDK for the [ShardX](https://shardx.com?utm_source=shardx&utm_medium=referral&utm_campaign=shardx-launcher)
//! anti-detect browser. Mirrors the Python (`shardx`) and Node
//! (`@proxyshard/shardx`) SDKs: on first use it downloads the engine and the
//! bundled fingerprint library from the ProxyShard CDN into a per-user cache
//! dir (the Widevine CDM from Google), then launches isolated profiles with
//! the same spoofing flags the desktop launcher uses.
//!
//! Kage's fork (`kage-shardx`, see `UPSTREAM.md`): the launch makes no side requests through
//! the profile's proxy (no UDP/TLS probe, geo lookup or Widevine fetch), the chromiumoxide
//! `control`/`motion` layers and the ShardX-proxy TLS/MASQUE code are stripped, and the engine
//! sits behind [`EngineProvider`] ([`ShardXCdn`] today).
//!
//! ```no_run
//! use kage_shardx::{LaunchOptions, ShardX, ShardXOptions};
//!
//! # async fn run() -> anyhow::Result<()> {
//! let sdk = ShardX::new(ShardXOptions::default())?;
//! let profile = sdk.create_profile(None).await?;
//! let session = sdk
//!     .launch_cdp(profile, LaunchOptions { proxy: Some("http://k:tag@127.0.0.1:8080".into()), headless: true, ..Default::default() })
//!     .await?;
//! println!("{:?}", session.cdp_url);
//! # Ok(())
//! # }
//! ```

mod auto_resolve;
mod browser;
mod engine;
pub mod engine_caps;
mod geo;
mod host;
mod languages;
mod profile;
mod proxy;
mod randomize;
mod runtime;
mod screen;
mod widevine;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use rand::seq::IndexedRandom;
use serde_json::Value;

pub use auto_resolve::{has_auto_fields, resolve_auto_fields};
#[cfg(unix)]
pub use browser::CdpPipe;
pub use browser::{Browser, BrowserSession, LaunchOptions, RunAs, WebRtcMode};
pub use engine::{EngineInfo, EngineProvider, ShardXCdn, provider};
pub use geo::{GeoInfo, geo_check_via};
pub use host::{Size, host_logical_cores, host_ram_bucket_gb, host_ram_gb, host_screen_size};
pub use profile::{FingerprintLibrary, Profile, apply_engine_version, user_data_dir};
pub use proxy::{ParsedProxy, ProxyScheme, parse_proxy, proxy_to_arg, proxy_to_arg_tls};
pub use randomize::{
    LINUX_PLATFORM_VERSIONS, MACOS_PLATFORM_VERSIONS, WINDOWS_PLATFORM_VERSIONS, X86_CORES,
    mac_hw_configs, randomize_device_claims, randomize_hardware, randomize_platform_version,
    settle_platform_version,
};
pub use runtime::{
    Archive, CHROMIUM_VERSION, HostSpec, PUB_BASE, ProgressCb, Runtime, SDK_VERSION,
    default_cache_dir, host_spec,
};
pub use screen::{ScreenStrategy, apply_screen_strategy, default_screen_mode_for};

/// Construction options for [`ShardX`].
#[derive(Default)]
pub struct ShardXOptions {
    /// Where the engine, Widevine, and fingerprint library live
    /// (defaults to the per-OS app-data dir — see [`default_cache_dir`]).
    pub cache_dir: Option<PathBuf>,
    /// Per-profile user-data-dir root. Defaults to `<cache_dir>/profiles/`.
    pub profiles_dir: Option<PathBuf>,
    /// Optional download-progress callback `(label, received, total)`.
    pub progress: Option<ProgressCb>,
}

/// Result of [`ShardX::check_proxy`]: an explicit check, never run at launch.
#[derive(Debug, Clone)]
pub struct ProxyCheckResult {
    /// TCP connect time to the proxy.
    pub tcp_ms: u128,
    /// Geo of the proxy's exit, looked up through it.
    pub geo: GeoInfo,
}

/// Fresh 128-bit hex id for a saved profile (its folder + state key).
fn new_profile_id() -> String {
    format!("{:032x}", rand::random::<u128>())
}

fn hw_template_id<'a>(config: &'a Value, fallback: &'a str) -> &'a str {
    profile::template_id_of(config)
        .filter(|id| mac_hw_configs(id).is_some())
        .unwrap_or(fallback)
}

fn randomize_for_launch(profile: &mut Profile) {
    let template_id = hw_template_id(&profile.config, &profile.id).to_owned();
    randomize_hardware(&mut profile.config, Some(&template_id));
    randomize_platform_version(&mut profile.config);
}

/// Top-level façade — bundles the runtime, fingerprint library, and browser
/// launcher. Mirrors the Python `ShardX` class / Node `ShardX`.
pub struct ShardX {
    pub runtime: Arc<Runtime>,
    library: FingerprintLibrary,
    browser: Browser,
}

impl ShardX {
    pub fn new(opts: ShardXOptions) -> Result<Self> {
        let runtime = Arc::new(Runtime::new(
            opts.cache_dir,
            opts.profiles_dir,
            opts.progress,
        )?);
        Ok(Self {
            library: FingerprintLibrary::new(runtime.clone()),
            browser: Browser::new(runtime.clone()),
            runtime,
        })
    }

    /// All bundled fingerprint ids, optionally filtered by `navigator.platform`
    /// substring. Auto-installs the fingerprint library on first call.
    pub async fn list_profiles(&self, platform: Option<&str>) -> Result<Vec<String>> {
        self.runtime.install(false).await?;
        Ok(match platform {
            Some(p) => self.library.filter(Some(p)),
            None => self.library.ids(),
        })
    }

    /// Pick a random profile from the library. Auto-installs on first call.
    pub async fn random_profile(&self, platform: Option<&str>) -> Result<Profile> {
        let ids = self.list_profiles(platform).await?;
        let id = ids.choose(&mut rand::rng()).ok_or_else(|| {
            anyhow!(
                "No bundled profiles found{}.",
                platform
                    .map(|p| format!(" for platform={p}"))
                    .unwrap_or_default()
            )
        })?;
        self.library.load(id)
    }

    /// A library template by id (its config, for listings).
    pub fn template(&self, id: &str) -> Result<Profile> {
        self.library.load(id)
    }

    // ---- persistent profiles -------------------------------------------
    //
    // A *saved profile* is a frozen, uniquely-id'd copy of a library template
    // (or a random one) enriched with randomized hardware/platform_version —
    // the same thing the desktop launcher does on "create profile". It lives
    // in its own folder `<profiles_root>/<id>/` together with its browser
    // state, so you can reopen the exact same profile later or delete it.

    /// Create a new persistent profile from a library template (or a random
    /// template when `template` is `None`), enriched with randomized
    /// hardware + platform_version under a fresh unique id, and frozen to disk.
    /// Pass the returned profile straight to `launch` / `session`.
    pub async fn create_profile(&self, template: Option<&str>) -> Result<Profile> {
        self.create_profile_with(template, None).await
    }

    /// `create_profile` plus the claimed display refresh rate in Hz.
    ///
    /// No web API reports the refresh rate; a page measures it by timing
    /// requestAnimationFrame. Leaving it out is not neutral — the engine then
    /// claims 60, which is what most machines report, rather than the host's
    /// own screen. Frames can only be slowed, so a rate above the host's panel
    /// runs at the panel's.
    pub async fn create_profile_with(
        &self,
        template: Option<&str>,
        refresh_rate: Option<u32>,
    ) -> Result<Profile> {
        self.runtime.install(false).await?;
        let src = match template {
            Some(id) => self.library.load(id)?,
            None => self.random_profile(None).await?,
        };
        let template_id = hw_template_id(&src.config, &src.id).to_owned();
        let mut config = src.config;
        let id = new_profile_id();
        randomize_hardware(&mut config, Some(&template_id));
        randomize_platform_version(&mut config);
        randomize_device_claims(&mut config);
        if let Some(hz) = refresh_rate {
            if !(24..=480).contains(&hz) {
                anyhow::bail!("refresh_rate must be 24..480, got {hz}");
            }
            let obj = config
                .as_object_mut()
                .ok_or_else(|| anyhow!("fingerprint config is not an object"))?;
            let screen = obj
                .entry("screen")
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            match screen.as_object_mut() {
                Some(o) => {
                    o.insert("refresh_rate".into(), serde_json::json!(hz));
                }
                None => anyhow::bail!("`screen` is not an object"),
            }
        }
        let profile = Profile::new(config, Some(id));
        self.save_profile(&profile)?;
        Ok(profile)
    }

    /// Persist a profile's current config to its on-disk folder. Call this
    /// after mutating a reopened profile (e.g. `set_noise`) to keep changes.
    pub fn save_profile(&self, profile: &Profile) -> Result<()> {
        let path = self.profile_json_path(&profile.id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        browser::clear_for_write(&path)?;
        fs::write(&path, serde_json::to_string_pretty(&profile.config)?)?;
        Ok(())
    }

    /// Reopen a previously created profile by id (same fingerprint + state).
    pub fn open_profile(&self, id: &str) -> Result<Profile> {
        let path = self.profile_json_path(id);
        if !path.exists() {
            return Err(anyhow!("saved profile '{id}' not found"));
        }
        let config: Value = serde_json::from_str(&browser::read_profile_file(&path)?)?;
        Ok(Profile::new(config, Some(id.to_string())))
    }

    /// Ids of every saved profile, sorted.
    pub fn list_saved_profiles(&self) -> Result<Vec<String>> {
        let root = self.runtime.profiles_root();
        let mut out = Vec::new();
        if root.exists() {
            for entry in fs::read_dir(&root)? {
                let entry = entry?;
                if entry.path().join("profile.json").exists()
                    && let Some(name) = entry.file_name().to_str()
                {
                    out.push(name.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Delete a saved profile and all its state (cookies, cache, …). Waits a few seconds
    /// for a browser still closing on it; fails if it stays.
    pub fn delete_profile(&self, id: &str) -> Result<()> {
        if id.is_empty() || id == "." || id == ".." || id.contains(['/', '\\']) {
            return Err(anyhow!("invalid profile id '{id}'"));
        }
        let dir = self.runtime.profiles_root().join(id);
        runtime::remove_profile_dir(&dir, runtime::PROFILE_RELEASE_WAIT, |p| {
            fs::remove_dir_all(p)
        })
    }

    /// [kage-shardx] Whether a running browser holds saved profile `id` (its singleton lock).
    pub fn profile_in_use(&self, id: &str) -> bool {
        runtime::profile_in_use(&self.runtime.profiles_root().join(id))
    }

    fn profile_json_path(&self, id: &str) -> PathBuf {
        self.runtime.profiles_root().join(id).join("profile.json")
    }

    /// Launch a `Profile`. Get one from [`ShardX::create_profile`] (the
    /// recommended path — a persistent profile frozen from a library template
    /// or a random one), [`Profile::from_file`], or [`Profile::new`] for your
    /// own config. Library templates are never launched directly — go through
    /// `create_profile` so each run has a stable identity and the bundled
    /// fingerprint library stays untouched.
    ///
    /// `opts.randomize` re-rolls hardware_concurrency / device_memory /
    /// platform_version before launch (off by default; leave it off for a
    /// saved profile or its frozen fingerprint will drift).
    pub async fn launch(
        &self,
        mut profile: Profile,
        opts: LaunchOptions,
    ) -> Result<BrowserSession> {
        self.runtime.install(false).await?;
        if opts.randomize {
            randomize_for_launch(&mut profile);
        }
        self.browser.launch(profile, opts).await
    }

    /// Launch with the CDP endpoint enabled but **without** attaching a
    /// driver — returns the raw [`BrowserSession`]; connect your own CDP
    /// client to [`BrowserSession::cdp_url`]. Always available (no `control`
    /// feature needed).
    pub async fn launch_cdp(
        &self,
        profile: Profile,
        mut opts: LaunchOptions,
    ) -> Result<BrowserSession> {
        opts.cdp = true;
        let mut session = self.launch(profile, opts).await?;
        if session.cdp_url.is_none() && !session.has_cdp_pipe() {
            let _ = session.stop().await;
            return Err(anyhow!(
                "CDP endpoint unavailable — engine failed to expose remote-debugging port"
            ));
        }
        Ok(session)
    }

    /// Checks a proxy on request: TCP reachability and its exit's geo (looked up through it).
    pub async fn check_proxy(&self, proxy_url: &str) -> Result<ProxyCheckResult> {
        let parsed = parse_proxy(proxy_url)?;
        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(6),
            tokio::net::TcpStream::connect((parsed.connect_host(), parsed.port)),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "proxy {}:{} did not answer within 6 s",
                parsed.host,
                parsed.port
            )
        })??;
        let tcp_ms = started.elapsed().as_millis();
        let geo = geo_check_via(Some(&parsed), "ip-api.com").await?;
        Ok(ProxyCheckResult { tcp_ms, geo })
    }

    /// [kage-shardx] Fetches the Widevine CDM for the installed engine into the shared cache,
    /// directly (engine install time, never through a profile's proxy).
    pub async fn install_widevine(&self) -> Result<()> {
        self.runtime.install(false).await?;
        let cdm = self.runtime.widevine_cache_dir();
        widevine::install_widevine_direct(&cdm, &self.runtime.chromium_version(), None).await?;
        Ok(())
    }
}

#[cfg(test)]
mod delete_profile_tests {
    //! #176: `delete_profile` after a session removes the profile, or fails.
    use super::*;
    use crate::runtime::profile_dir_tests::{profile, tmp};

    fn sdk(root: &std::path::Path) -> ShardX {
        ShardX::new(ShardXOptions {
            cache_dir: Some(root.join("cache")),
            profiles_dir: Some(root.join("profiles")),
            progress: None,
        })
        .unwrap()
    }

    #[test]
    fn a_saved_profile_and_its_browser_data_go() {
        let t = tmp();
        let sdk = sdk(&t.0);
        let d = profile(&sdk.runtime.profiles_root());
        assert_eq!(sdk.list_saved_profiles().unwrap(), vec!["a".repeat(32)]);
        sdk.delete_profile(&"a".repeat(32)).unwrap();
        assert!(!d.exists());
        assert!(sdk.list_saved_profiles().unwrap().is_empty());
        sdk.delete_profile(&"b".repeat(32)).unwrap(); // unknown: nothing to do
    }

    #[test]
    fn an_id_that_is_not_a_folder_name_is_refused() {
        let t = tmp();
        let sdk = sdk(&t.0);
        let d = profile(&sdk.runtime.profiles_root());
        for bad in ["", ".", "..", "../x", "a/b", "a\\b"] {
            assert!(sdk.delete_profile(bad).is_err(), "{bad:?}");
        }
        assert!(d.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_profile_that_cannot_be_deleted_fails() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let t = tmp();
        let sdk = sdk(&t.0);
        let d = profile(&sdk.runtime.profiles_root());
        fs::set_permissions(
            d.join("Default").join("Network"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        assert!(sdk.delete_profile(&"a".repeat(32)).is_err());
    }

    #[tokio::test]
    async fn create_profile_and_launch_randomize_macos_hardware_via_template_id() {
        let t = tmp();
        let sdk = sdk(&t.0);
        // Mark an offline dummy engine binary so create_profile never touches the CDN.
        let bin = sdk.runtime.binary_path();
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, "bin").unwrap();
        sdk.runtime.use_installed().unwrap();

        let fp_dir = sdk.runtime.fingerprints_dir();
        let template = serde_json::json!({
            "name": "MacBook Pro 14 (M2 Pro)",
            "_meta": { "gpu_preset_id": "mac-m2-pro-mbp14" },
            "navigator": {
                "platform": "macOS",
                "hardware_concurrency": 2,
                "device_memory": 2,
                "platform_version": "14.8.8"
            },
            "webgl": {
                "renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)"
            }
        });
        fs::write(fp_dir.join("mac-m2-pro-mbp14.json"), template.to_string()).unwrap();

        let created = sdk.create_profile(Some("mac-m2-pro-mbp14")).await.unwrap();
        assert_eq!(created.id.len(), 32);
        let pairs = mac_hw_configs("mac-m2-pro-mbp14").unwrap();
        let got = (
            created.config["navigator"]["hardware_concurrency"]
                .as_u64()
                .unwrap(),
            created.config["navigator"]["device_memory"]
                .as_u64()
                .unwrap(),
        );
        assert!(
            pairs.contains(&got),
            "create_profile must randomize macOS hardware from template pairs, got {got:?}"
        );

        // Reopen with a 32-hex saved profile id and sentinel values, then run launch randomization.
        let mut reopened = sdk.open_profile(&created.id).unwrap();
        reopened.config["navigator"]["hardware_concurrency"] = serde_json::json!(1);
        reopened.config["navigator"]["device_memory"] = serde_json::json!(1);
        randomize_for_launch(&mut reopened);
        let after = (
            reopened.config["navigator"]["hardware_concurrency"]
                .as_u64()
                .unwrap(),
            reopened.config["navigator"]["device_memory"]
                .as_u64()
                .unwrap(),
        );
        assert!(
            pairs.contains(&after),
            "launch randomize must resolve template id from config, got {after:?}"
        );
    }
}
