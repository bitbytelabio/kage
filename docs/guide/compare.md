# Comparison

Side-by-side comparison of Kage with Burp Suite Community, Burp Suite Professional, Caido, and mitmproxy. Every claim about another product comes from the linked page, read on 2027-01-01. Features available through an extension or official plugin are marked as such. Rows marked "Not documented" mean the pages checked did not state the feature.

Note on PortSwigger BApp Store pages: several extensions display both `Professional` and `Community` labels at the top of the page without an edition compatibility sentence in the body text; those labels are noted per row below.

## Summary

| Feature | Kage | Burp Suite Community | Burp Suite Professional | Caido | mitmproxy |
| --- | --- | --- | --- | --- | --- |
| Upstream fingerprint | Mirrors client TLS, HTTP/2, QUIC, HTTP/3; 11 profiles | Java TLS; extension (`Bypass Bot Detection`) changes ciphers | Java TLS; extension (`Bypass Bot Detection`) changes ciphers | Not documented | OpenSSL config; third-party addon (`mitmcloak`) |
| Browser profiles | Built in (separate fingerprint, cookies, history tag, passkeys; headed or headless) | One built-in browser; extension (`PwnFox For Chromium`, up to 8 profiles) | One built-in browser; extension (`PwnFox For Chromium`, up to 8 profiles) | No built-in browser; extension (`PwnFox`, Firefox containers) | No |
| HTTP/3 interception | Built in (`--quic-reverse`, `--socks5-udp`, `--transparent-udp`) | Extension (`HTTP/3 Adapter`) | Extension (`HTTP/3 Adapter`, Turbo Intruder `HTTP3`) | Not documented | Built in (`aioquic`; reverse, local, WireGuard; QUIC v1) |
| Single-packet race attacks | Built in (HTTP/2, HTTP/3; HTTP/1 last-byte) | Built in (HTTP/2; HTTP/1 last-byte); extension (Turbo Intruder HTTP/3) | Built in (HTTP/2; HTTP/1 last-byte); extension (Turbo Intruder HTTP/3) | Built in (HTTP/2, experimental stack; last-byte) | No (Python addons) |
| Vault & virtual authenticator | Built in (ES256 passkeys, HOTP/TOTP/Steam, `{{acct:…}}`, masked output) | Extension (`Multi-TOTP Authenticator`); no passkey vault documented | Extension (`Multi-TOTP Authenticator`); no passkey vault documented | Not documented | No (Python addons) |
| Shared project, CLI & MCP | Built in (desktop + CLI share `kaged`; NDJSON CLI, stdio MCP) | No saved projects; extension (`MCP Server`, SSE/stdio) | Saved projects; built-in Burp MCP (localhost HTTP) | Workspaces; third-party MCP server | Flow dumps; Python API; no official MCP |
| Agent scope & audit log | Enforced on agent sends (DR-1); mutating/sending call log | Extension MCP target approval; no audit log documented | Built-in MCP call log & kill switch; scope gate not documented | Scope presets; MCP enforcement & audit log not documented | No (Python addons) |
| Out-of-band (OAST) | Built in (Interactsh v1 client; self-hosted or opt-in public pool) | No | Built in (Collaborator; public or self-hosted) | Built in OOB (Individual/Team); official plugin (`QuickSSRF`) | No (Python addons) |
| Authorization matrix | Built in (multi-persona matrix & live replay) | Extension (`AuthMatrix`, `Autorize`) | Extension (`AuthMatrix`, `Autorize`) | Official plugin (`Autorize`) | No (Python addons) |
| WireGuard tunnels | Inbound listener + upstream `wireguard://` (failover, rotation) | Not documented (HTTP/SOCKS upstreams) | Not documented (HTTP/SOCKS upstreams) | Not documented (HTTP/SOCKS upstreams) | Inbound VPN server (`--mode wireguard`); HTTP/HTTPS upstreams |
| Formal proofs | 5 crates proved with Verus (`--no-cheating`) | Not documented | Not documented | Not documented | Not documented |
| Performance | 8,785 requests/s ([1 KiB, 64 connections](performance.md)) | Not measured | Not measured | Not measured | 1,553 requests/s ([same test](performance.md)) |
| Active scanner | Built in (52 Rhai checks) | No | Built in (crawler, scanner, BChecks) | Official plugin (`Scanner`) | No |
| Price & license | Free (Apache-2.0; see `NOTICE`) | Free (proprietary) | $499/user annual (proprietary) | Basic free; Individual $20/mo+tx; Team $45/seat/mo+tx; closed source | Free (MIT) |
| Plugin store | No (Rhai + `--hook-rpc`; DR-7) | BApp Store (excludes Pro-only BApps) | BApp Store (includes Pro-only BApps) | Plugin Store (91 plugins; Basic: 3) | No store (Python addons) |
| Windows | No (CLI under WSL; DR-10) | Yes (x86_64, ARM64) | Yes (x86_64, ARM64) | Yes | Yes (installer, Store, WSL) |

## Row details and sources

### Upstream fingerprint

Release builds of Kage replay each client's TLS ClientHello, HTTP/2 connection preface, QUIC transport parameters, and HTTP/3 SETTINGS upstream over BoringSSL, and embed 11 browser profiles in `crates/kage-engine/profiles/` ([fingerprints.md](fingerprints.md)). Burp Suite's upstream TLS settings use the Java installation's protocols and ciphers or a user-selected subset; the `Bypass Bot Detection` BApp (tagged `Professional` and `Community`) mutates cipher suites and offers HTTP/1 downgrade rather than mirroring a client ClientHello or QUIC parameters. Caido's docs index and plugin store list no TLS or HTTP/2 fingerprint mirroring option or plugin. mitmproxy exposes OpenSSL cipher configuration via `ciphers_server` and `tls_version_server_min`, while the third-party `mitmcloak` addon replaces mitmproxy's upstream leg with captured TLS/HTTP/2 fingerprints and notes an `httpcloak` QUIC path.

- Burp Suite TLS settings: <https://portswigger.net/burp/documentation/desktop/settings/network/tls> (read 2027-01-01)
- Burp `Bypass Bot Detection` BApp: <https://portswigger.net/bappstore/50fd63182afe43b7a3cf99b523f313f9> (read 2027-01-01)
- Caido docs index: <https://docs.caido.io/llms.txt> (read 2027-01-01)
- Caido plugin store: <https://www.caido.io/plugins/> (read 2027-01-01)
- mitmproxy options (`ciphers_server`, `tls_version_server_min`): <https://docs.mitmproxy.org/stable/concepts/options/> (read 2027-01-01)
- mitmproxy third-party `mitmcloak` addon: <https://github.com/sardanioss/mitmcloak> (read 2027-01-01)

### Browser profiles

Kage manages named browser profiles (`crates/kage-daemon/src/fns/browser.rs`), each with its own ShardX fingerprint template, cookie and storage state, `profile-<name>` source tag in history, linked account ES256 passkeys, and `--headed` or `--headless` window mode. Burp Suite documents one built-in browser; the `PwnFox For Chromium` BApp (tagged `Professional` and `Community`) launches up to 8 Chromium profiles with separate user data directories and color-coded traffic. Caido ships no embedded browser and pairs a system browser with the official `PwnFox` plugin for Firefox containers. mitmproxy is a proxy without managed browser profiles.

- Burp's browser: <https://portswigger.net/burp/documentation/desktop/tools/burps-browser> (read 2027-01-01)
- Burp `PwnFox For Chromium` BApp: <https://portswigger.net/bappstore/239c6b45a4ae4834acc90202566a1aac> (read 2027-01-01)
- Caido browser and setup: <https://docs.caido.io/burp-suite/core/browser-and-setup> (read 2027-01-01)
- Caido `PwnFox` plugin: <https://www.caido.io/plugins/pwnfox/> (read 2027-01-01)

### HTTP/3 interception

Kage terminates QUIC and intercepts HTTP/3 in `--quic-reverse`, `--socks5-udp`, and `--transparent-udp` modes, and can send upstream over HTTP/3 via `--upstream-h3` ([proxy.md](proxy.md)). Burp Suite uses the `HTTP/3 Adapter` BApp (tagged `Professional` and `Community`; the GitHub README states it bypasses upstream proxies and omits adapted traffic from Logger), alongside Turbo Intruder's `HTTP3` engine. Caido's docs index and plugin store list no HTTP/3 or QUIC interception feature. mitmproxy implements HTTP/3 over `aioquic` in reverse proxy, local, and WireGuard modes, supporting QUIC v1 (v2 not yet supported; Client Replay broken; tested mainly with cURL).

- PortSwigger HTTP/3 research post: <https://portswigger.net/research/http3-in-burp-suite> (read 2027-01-01)
- Burp `HTTP/3 Adapter` BApp: <https://portswigger.net/bappstore/bfd526811899438080ca4bb6b8a03ab5> (read 2027-01-01)
- Burp `HTTP/3 Adapter` source: <https://github.com/portswigger/http-3-adapter> (read 2027-01-01)
- Caido docs index: <https://docs.caido.io/llms.txt> (read 2027-01-01)
- mitmproxy protocols: <https://docs.mitmproxy.org/stable/concepts/protocols/> (read 2027-01-01)

### Single-packet race attacks

Kage's Intruder engine (`crates/kage-intruder/src/engine/`) implements single-packet gated batches for both HTTP/2 and HTTP/3 (holding the final byte or stream FIN until one synchronous write pass), plus HTTP/1 last-byte synchronization. Burp Repeater supports parallel tab groups using the HTTP/2 single-packet attack and HTTP/1 last-byte synchronization; the `Trigger race conditions` custom action is marked Professional, and HTTP/3 race techniques (Single Datagram Attack and QPACK Blocked Streams) live in the Turbo Intruder extension. Caido's Replay Pipelines support Single Packet Attack (requiring its experimental HTTP/2 stack) and Last Byte Synchronization. mitmproxy provides no built-in race-condition sender; requests are scripted through Python addons.

- Burp Repeater send group in parallel: <https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group> (read 2027-01-01)
- PortSwigger HTTP/3 research post (Turbo Intruder): <https://portswigger.net/research/http3-in-burp-suite> (read 2027-01-01)
- Caido Replay Pipelines: <https://docs.caido.io/app/guides/replay_test_race_conditions> (read 2027-01-01)

### Vault & virtual authenticator

Kage's vault (`crates/kage-vault`) stores test accounts, HOTP/TOTP/Steam OTP, recovery codes, and ES256 software passkeys synced into browser profiles' virtual authenticators (including ceremony override flags for negative testing), expands `{{acct:NAME.FIELD}}` and `{{secret:LABEL}}` placeholders at send time, and masks secret values in agent views ([testing.md](testing.md)). In Burp Suite, `Multi-TOTP Authenticator` (tagged `Professional` and `Community`) inserts TOTP codes into requests, and `Passkey Scanner` (tagged `Professional`) checks WebAuthn traffic for issues; neither is a virtual authenticator or masked credential vault. Caido's docs index lists environment variables but no passkey, WebAuthn, TOTP, or virtual authenticator feature. mitmproxy leaves credential handling to Python addons.

- Burp `Multi-TOTP Authenticator` BApp: <https://portswigger.net/bappstore/8f6e0539e1284794b81afbf747d4bfb1> (read 2027-01-01)
- Burp `Passkey Scanner` BApp: <https://portswigger.net/bappstore/84da5e8f47f94740a214954e3054935c> (read 2027-01-01)
- Caido docs index: <https://docs.caido.io/llms.txt> (read 2027-01-01)

### Shared project, CLI & MCP

Kage's desktop app (`kage-desktop`) and CLI (`kage`) attach to the same `kaged` daemon and project directory (on another machine, the app connects over ssh or a control port, DR-12), with NDJSON output, exit codes `0`–`9`, `kage exec`, and a built-in stdio MCP server (`kage mcp`, [agents.md](agents.md)). Burp Suite Community does not include saved project files; both editions can use PortSwigger's `MCP Server` BApp (SSE on `127.0.0.1:9876` and a packaged stdio proxy), while Burp Suite Professional adds a built-in Burp MCP server on `http://127.0.0.1:9877/mcp` with per-agent tokens and saved project access. Caido persists traffic in Workspaces (Basic: 2 projects; Individual/Team: unlimited) and documents a community-developed `caido-mcp-server` that is explicitly not officially affiliated with Caido. mitmproxy saves stream dumps via `save_stream_file` and exposes a Python addon API with no official MCP server.

- Burp Community vs Professional table: <https://portswigger.net/burp/communitydownload> (read 2027-01-01)
- Burp `MCP Server` BApp: <https://portswigger.net/bappstore/9952290f04ed4f628e624d0aa9dccebc> (read 2027-01-01)
- Burp built-in MCP server: <https://portswigger.net/burp/pro/mcp-server> (read 2027-01-01)
- Caido Workspaces & projects: <https://docs.caido.io/burp-suite/core/project-and-configuration> (read 2027-01-01)
- Caido MCP tutorial: <https://docs.caido.io/app/tutorials/mcp> (read 2027-01-01)
- mitmproxy `save_stream_file` option: <https://docs.mitmproxy.org/stable/concepts/options/> (read 2027-01-01)

### Agent scope & audit log

In Kage, `scope.enforce` gates agent-originated egress (`http.send`, jobs, `grpc.*`, `graphql.*`, `browser.open`, crawl, `icpt.fwd`, `rewrite.add`, `ws.send`) while leaving the capture proxy transparent (DR-1 in [../decisions.md](../decisions.md)), and `audit.ls` records mutating and sending calls with keyed argument hashes, outcomes, and durations (`crates/kage-daemon/src/fns/audit.rs`). Burp's `MCP Server` BApp documents configurable target approval for HTTP requests and history access; Burp Professional's built-in MCP records an Activity tab per agent (`Time`, `Tool`, `Activity`, `Arguments`, `Duration`, `Outcome`) and a per-agent kill switch, though neither Burp MCP page documents enforcing target scope on agent sends. Caido documents scope presets, and its MCP tutorial does not state whether the community MCP server enforces scope or writes an audit log. mitmproxy has no built-in agent scope gate or audit log.

- Burp `MCP Server` BApp: <https://portswigger.net/bappstore/9952290f04ed4f628e624d0aa9dccebc> (read 2027-01-01)
- Burp built-in MCP docs: <https://portswigger.net/burp/documentation/desktop/tools/burp-mcp> (read 2027-01-01)
- Burp built-in MCP product page: <https://portswigger.net/burp/pro/mcp-server> (read 2027-01-01)
- Caido MCP tutorial: <https://docs.caido.io/app/tutorials/mcp> (read 2027-01-01)
- Caido docs index: <https://docs.caido.io/llms.txt> (read 2027-01-01)

### Out-of-band (OAST)

Kage includes a pure-Rust Interactsh v1 client (`crates/kage-oast`) covering DNS, HTTP(S), mail, LDAP, FTP, and SMB callbacks, custom HTTP responses, and hosted files; it targets a self-hosted `interactsh-server` v1.4.1 by default, and the public ProjectDiscovery pool requires `oast.allow_public=true` (DR-2 in [../decisions.md](../decisions.md)). Kage does not embed an Interactsh server binary (`kage oast listen` connects to an Interactsh server as a standalone client). Burp Suite Community excludes Burp Collaborator; Burp Suite Professional includes Collaborator (DNS, HTTP/HTTPS, SMTP/SMTPS) using either PortSwigger's public server or a private self-hosted instance. Caido includes a built-in OOB panel for Individual and Team plans (the docs read do not state self-hosting or a full protocol list), and offers the official `QuickSSRF` plugin using Interactsh for DNS, HTTP, SMTP, FTP, LDAP, and SMB (self-hosted configuration is not stated on its store page or README). mitmproxy has no built-in OAST client.

- Burp Community vs Professional table: <https://portswigger.net/burp/communitydownload> (read 2027-01-01)
- Burp Collaborator server: <https://portswigger.net/burp/documentation/collaborator/server> (read 2027-01-01)
- Caido OOB quickstart: <https://docs.caido.io/app/quickstart/oob> (read 2027-01-01)
- Caido OOB testing guide: <https://docs.caido.io/app/guides/oob_testing> (read 2027-01-01)
- Caido `QuickSSRF` plugin: <https://www.caido.io/plugins/quickssrf/> (read 2027-01-01)
- Caido `QuickSSRF` README: <https://raw.githubusercontent.com/caido-community/quickssrf/main/README.md> (read 2027-01-01)

### Authorization matrix

Kage includes `authz matrix` and continuous `authz_live` jobs (`crates/kage-session/src/authz.rs`) that replay requests across multiple personas and unauthenticated probes. Burp Suite relies on BApp extensions such as `AuthMatrix` (multi-user, multi-role tables; requires Jython 2.7.0+) and `Autorize` (high-privilege, low-privilege, and unauthenticated replay), both carrying `Professional` and `Community` labels on their BApp Store pages. Caido offers the official `Autorize` plugin, whose tutorial documents `Baseline`, `Mutated`, and `No-Auth` request profiles (multiple low-privilege personas are not documented in the tutorial or README). mitmproxy has no built-in authorization matrix.

- Burp `AuthMatrix` BApp: <https://portswigger.net/bappstore/30d8ee9f40c041b0bfec67441aad158e> (read 2027-01-01)
- Burp `Autorize` BApp: <https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f> (read 2027-01-01)
- Caido `Autorize` tutorial: <https://docs.caido.io/app/tutorials/autorize> (read 2027-01-01)
- Caido `Autorize` README: <https://github.com/caido-community/autorize> (read 2027-01-01)

### WireGuard tunnels

Kage runs both an inbound WireGuard listener (`--wireguard`) for capturing devices and upstream WireGuard tunnels (`wireguard://NAME[,NAME…][?mode=failover|rotate]`) that carry TCP, UDP, and HTTP/3 with tunnel failover and per-host rotation, failing with HTTP 502 instead of going direct (`crates/kage-proxy/src/wg_upstream/`). Burp Suite and Caido document HTTP and SOCKS upstream proxies with no WireGuard documentation in the pages checked. mitmproxy includes an inbound userspace WireGuard VPN server (`--mode wireguard`) for capturing devices and documents explicit HTTP and HTTPS upstream proxy modes, not upstream WireGuard tunnels.

- Caido upstream proxies: <https://docs.caido.io/app/guides/upstream> (read 2027-01-01)
- Caido docs index: <https://docs.caido.io/llms.txt> (read 2027-01-01)
- mitmproxy proxy modes: <https://docs.mitmproxy.org/stable/concepts/modes/> (read 2027-01-01)

### Formal proofs

Kage checks five crates with Verus via `scripts/verus.sh` using `--no-cheating` (rejecting `assume`, `admit`, `external_body`, and `assume_specification`): `kage-http` (HTTP/1 body lengths, chunk sizes and padded HTTP/2 data bounds), `kage-quic` (QPACK insert counts and integers, QUIC variable-length integers and packet numbers), `kage-scope` (IP classification, private and reserved ranges, CIDR matching, DNS names), `kage-verdict` (timing, SQLi, and race verdicts), and `kage-view` (overlapping redaction spans). No comparable theorem-prover verification was documented on the product pages checked for Burp Suite, Caido, or mitmproxy.

- Architecture & proofs: [architecture.md](architecture.md)

### Performance

Local loopback HTTPS benchmarks comparing Kage (`kaged` + `kage`) against `mitmdump -w` with disk recording and upstream TLS verification enabled on both live in [performance.md](performance.md). With 1 KiB JSON answers at 64 connections Kage 4.2.0 handled 8,785 requests per second and mitmproxy 12.3.2 handled 1,553. Burp Suite and Caido are not benchmarked because a fair run requires an account or license.

- Benchmark method and results: [performance.md](performance.md)

### Active scanner

Kage ships 52 built-in active scan checks in sandboxed Rhai (`crates/kage-scan/scripts/active/`), plus passive scanning and custom Rhai check directories. Burp Suite Community excludes the vulnerability scanner and crawler; Burp Suite Professional includes both plus BChecks. Caido provides passive and active scanning through the official `Scanner` plugin (listed under Official Plugins by Caido Labs Inc. on the plugin store, though Caido's Burp comparison page refers to it as a community plugin). mitmproxy includes no vulnerability scanner.

- Burp Community vs Professional table: <https://portswigger.net/burp/communitydownload> (read 2027-01-01)
- Burp Professional features: <https://portswigger.net/burp/pro/features> (read 2027-01-01)
- Caido `Scanner` tutorial: <https://docs.caido.io/app/tutorials/scanner> (read 2027-01-01)
- Caido Scans comparison: <https://docs.caido.io/burp-suite/core/scans> (read 2027-01-01)
- Caido plugin store: <https://www.caido.io/plugins/> (read 2027-01-01)

### Price & license

Kage is free under Apache-2.0, with parts retaining other terms listed in [`NOTICE`](../../NOTICE) (including MIT, dual MIT/Apache-2.0, OFL-1.1, LGPL-3.0, and AGPL-3.0 derived files). Burp Suite Community is free and proprietary; Burp Suite Professional's product page lists `Buy - $499`, and PortSwigger's licensing-model FAQ describes annual per-user subscriptions (that FAQ displays a notice that it may no longer be accurate). Caido is closed source: Basic is free (2 projects, 7 workflows, 3 plugins), Individual is `$20.00+tx` billed monthly, Team is `$45.00+tx` per seat billed monthly (up to 50 seats), and Enterprise uses custom pricing. mitmproxy is free under the MIT License.

- Burp Suite Professional product page: <https://portswigger.net/burp/pro> (read 2027-01-01)
- Burp Suite licensing model FAQ: <https://portswigger.net/support/burp-suite-licensing-model> (read 2027-01-01)
- Caido pricing: <https://www.caido.io/pricing/> (read 2027-01-01)
- mitmproxy license: <https://raw.githubusercontent.com/mitmproxy/mitmproxy/main/LICENSE> (read 2027-01-01)

### Plugin store

Kage has no plugin store or dynamic plugin SDK (DR-7 in [../decisions.md](../decisions.md)); extensibility uses sandboxed Rhai scripts, `--hook-rpc` (DR-5), the gRPC API, CLI, and MCP. Burp Suite offers the BApp Store, with Community Edition excluding Pro-exclusive BApps (the BApp Store page did not render a total count in the fetched HTML). Caido's Plugin Store shows 91 plugins (18 official, 73 community), with the Basic plan limited to 3 plugins. mitmproxy has no plugin store; extensions are Python addon scripts loaded with `-s` and hot-reloaded on save.

- Burp BApp Store: <https://portswigger.net/bappstore> (read 2027-01-01)
- Burp Community vs Professional table: <https://portswigger.net/burp/communitydownload> (read 2027-01-01)
- Caido plugin store: <https://www.caido.io/plugins/> (read 2027-01-01)
- Caido pricing: <https://www.caido.io/pricing/> (read 2027-01-01)
- mitmproxy addons overview: <https://docs.mitmproxy.org/stable/addons/overview/> (read 2027-01-01)

### Windows

Kage does not run natively on Windows; the CLI runs under WSL (DR-10 in [../decisions.md](../decisions.md)). Burp Suite supports Windows (Intel 64-bit and ARM64), Linux (Intel and ARM 64-bit), and macOS (Intel 64-bit and Apple M1). Caido supports Windows, Linux, and macOS. mitmproxy supports Windows (installer, Microsoft Store, and WSL), Linux, and macOS (Apple Silicon only).

- Burp Suite downloads: <https://portswigger.net/burp/downloads> (read 2027-01-01)
- Burp Suite system requirements: <https://portswigger.net/burp/documentation/desktop/getting-started/system-requirements> (read 2027-01-01)
- Caido quickstart: <https://docs.caido.io/app/quickstart/> (read 2027-01-01)
- mitmproxy installation: <https://docs.mitmproxy.org/stable/overview/installation/> (read 2027-01-01)

## Choose something else when

- You need native Windows desktop support without WSL: choose Burp Suite, Caido, or mitmproxy (DR-10).
- You depend on a plugin marketplace, BApp extensions, BChecks, Nuclei YAML templates, or Java/Montoya extensions: choose Burp Suite or Caido (DR-7, DR-15).
- You need DOM Invader or an embedded HTML rendering view inside the proxy: choose Burp Suite (DR-16, DR-17).
- You need a browser-based web UI or real-time multi-user projects with RBAC: choose Caido Team/Enterprise or another client-server tool (DR-11, DR-13).
- You want a Python scripting environment, an MIT-only license without LGPL/AGPL-derived files, or an existing `mitmdump` workflow: choose mitmproxy.
- You need a commercial support contract, invoices, or purchase orders: choose Burp Suite Professional or Caido.
