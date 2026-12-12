# kage-shardx upstream log

Fork of `noruma-shardx` (MIT, see `LICENSE`), itself a fork of ProxyShard's ShardX Rust SDK.

| Base | Value |
|---|---|
| noruma commit | `526d65d` (`crates/noruma-shardx`; identical to FUJIN's vendored copy) |
| ShardX SDK | `2.1.8` (`SDK_VERSION`) |
| Engine | `CHROMIUM_VERSION = 158.0.8127.88` |

## Local patches `[kage-shardx]`

1. **Stripped** `control.rs`, `motion.rs` (chromiumoxide `control` feature; `kage-browser` has its
   own CDP client), `proxy_tls.rs`, `connect_udp.rs` (TLS/MASQUE to ShardX proxies) and their
   probe code in `proxy.rs`; dropped `ring`, `rustls*`, `tokio-rustls`, `webpki-roots`,
   `chromiumoxide*`, `futures`. `widevine.rs` verifies CRX3 signatures with `aws-lc-rs`
   (ring-compatible API) instead of `ring`.
2. **Launch makes no side traffic through the profile's proxy** (`browser.rs`): no pre-launch
   UDP/TLS probe; QUIC off unless `LaunchOptions::quic`; WebRTC `Block` behind a proxy unless
   set; no WebRTC public-IP lookup.
3. **Geo** (`auto_resolve.rs`): `resolve_auto_fields(cfg, proxy, lookup)`; launches look up only
   with `LaunchOptions::geo_auto`, directly; otherwise host timezone/locale, no request.
4. **Widevine**: never fetched at launch; `ShardX::install_widevine` fetches it directly into the
   shared cache; `LaunchOptions::widevine` copies it into a profile.
5. **`check_proxy`**: explicit only; TCP reachability plus the exit's geo.
6. **Engine-provider seam** (`engine.rs`): `EngineProvider { id, resolve, install }`, implemented
   by `ShardXCdn`; `Runtime::remote_versions` reports the CDN build and its `min_sdk_version`.
7. `ShardX::profile_in_use(id)` exposes the singleton-lock check, so a launch on a profile an
   orphaned engine still holds fails fast instead of waiting for a CDP port.
8. Workspace lints with `unsafe_code = "allow"` (libc/Win32 FFI); `pub` items reachable only in
   the crate became `pub(crate)`; SAFETY comments on test `geteuid` calls.
9. `ShardX::template(id)` exposes a library template's config (Kage listings).

## Sync policy

- Sync when the CDN manifest's `min_sdk_version` passes `SDK_VERSION` or a new
  `CHROMIUM_VERSION` ships (`kage browser engine check` reports both; an installed engine keeps
  running, fresh installs are refused).
- Diff noruma-shardx (and ProxyShard `sdks/rust`) from the base above to the new head, port the
  changes to the kept files only, re-apply the patches above, then update the base table.
- No reverse flow: fixes here are not pushed to noruma; FUJIN keeps using noruma-shardx.
