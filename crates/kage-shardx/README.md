# kage-shardx

Kage's fork of `noruma-shardx`, the launcher SDK of the ShardX anti-detect browser engine
(patched Chromium plus a bundled fingerprint library). `kage-browser` builds Kage's browser
profiles on it. Base, local patches and the sync policy: [`UPSTREAM.md`](UPSTREAM.md).

On first use it downloads the engine and the fingerprint library from ProxyShard's CDN into a
per-user cache (`default_cache_dir`), so projects share one engine. Profiles are
`<profiles_dir>/<id>/profile.json` plus the user-data-dir. Supported hosts: macOS arm64,
Windows x64, Linux x64.

```rust,no_run
use kage_shardx::{LaunchOptions, ShardX, ShardXOptions, WebRtcMode};

# async fn run() -> anyhow::Result<()> {
let sdk = ShardX::new(ShardXOptions { profiles_dir: Some("kage-data/_browser/profiles".into()), ..Default::default() })?;
let profile = sdk.create_profile(None).await?;
let mut session = sdk
    .launch_cdp(
        profile,
        LaunchOptions {
            proxy: Some("http://k:profile-alice@127.0.0.1:8080".into()),
            headless: true,
            webrtc: Some(WebRtcMode::Block),
            ..Default::default()
        },
    )
    .await?;
println!("CDP at {:?}", session.cdp_url);
session.stop().await?;
# Ok(())
# }
```

What differs from upstream, in short: a launch sends nothing through the profile's proxy except
the browser's own traffic (no UDP/TLS probe, geo lookup or Widevine fetch), QUIC is off and
WebRTC blocked behind a proxy unless asked, `"auto"` geo fields resolve from the host unless
`geo_auto`, and the engine sits behind `EngineProvider` (`ShardXCdn` today).
