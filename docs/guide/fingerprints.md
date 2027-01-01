# Browser fingerprints

Release binaries include the `browser-fingerprint` feature. When enabled, the proxy's upstream connections replay the client's own TLS and HTTP fingerprint instead of the proxy's:

- **TCP (TLS + HTTP/2):** parses each client's TLS ClientHello and HTTP/2 connection preface and replays them on BoringSSL (`btls`) and `http2` (cipher, group, and signature-algorithm lists, GREASE, extension order, ALPS, certificate compression, ECH GREASE, trust anchors, SETTINGS order, window update, stream priority, and pseudo-header order). Chromium-based browsers keep their exact JA4 and Akamai HTTP/2 fingerprint; other clients (Firefox, curl, Python) get the closest BoringSSL equivalent.
- **QUIC (HTTP/3):** mirrors the QUIC ClientHello, transport parameters (order, values, GREASE), connection ID lengths, and HTTP/3 SETTINGS, stream order, and pseudo-header order. With embedded profiles, Chrome, Edge, and Safari match over TCP and QUIC, and Firefox over TCP. Because BoringSSL's QUIC ClientHello is TLS 1.3 only, Firefox's `extended_master_secret` and `renegotiation_info` extensions are absent there.

## Embedded profiles

Profiles live in `crates/kage-engine/profiles/` and let requests impersonate a browser even without one behind the proxy:

| Family | OS | Embedded majors | Alias (newest) |
| --- | --- | --- | --- |
| Chrome | macOS | 158, 159 | `chrome-macos` |
| Chrome | Windows | 158, 159 | `chrome-windows` |
| Chrome | Android | 159 | `chrome-android` |
| Edge | Windows | 158 | `edge-windows` |
| Firefox | macOS | 161, 162 | `firefox-macos` |
| Firefox | Windows | 162 | `firefox-windows` |
| Safari | macOS | 27 | `safari-macos` |
| Safari | iOS | 26 | `safari-ios` |

`<browser>-<os>` selects the newest major (`kage fp profiles` marks it `latest`); older majors stay selectable by exact id (e.g., `chrome-158-windows`). Mobile profiles serve a client whose hello matches them or a request that explicitly names them; they are never used as the fallback for an unmatched client.

## Commands and scripts

```sh
kage fp profiles                                                       # list embedded profiles
kage fp send --profile chrome-windows --http 3 https://quic.browserleaks.com/
kage send ID --fingerprint profile:chrome-macos                        # replay using a profile
kage fp serve --listen '[::]:4433' --out profiles                      # capture oracle (HTTPS + HTTP/3)

uv run scripts/fp-capture.py                                           # macOS Chrome, Firefox, Safari
uv run scripts/fp-capture.py --remote WINDOWS_HOST --browsers chrome,edge,firefox   # over ssh
uv run scripts/fp-capture.py --browsers "" --android emulator-5554 --vphone myphone
uv run scripts/fp-versions.py --vphone myphone                         # check which profiles trail stable
uv run scripts/fp-diff.py --quic --profile chrome-macos                # live check against Chrome
```

Refreshing embedded profiles is documented step by step in [../browser-profiles.md](../browser-profiles.md).

## Building and debugging

Building with `browser-fingerprint` requires CMake, a C++17 compiler, and `libclang` (for BoringSSL and its bindings); see [install.md](install.md).

- `KAGE_BROWSER_FINGERPRINT=0`: disables mirroring at runtime and uses `rustls` and `hyper` upstream.
- `KAGE_FP_DUMP_DIR=<dir>`: saves each client's raw ClientHello and initial HTTP/2 bytes for debugging.
