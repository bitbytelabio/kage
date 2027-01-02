<p align="center">
  <img src="assets/brand/kage-banner.gif" alt="KAGE — intercepting proxy and web security toolkit" width="100%">
</p>

<h1 align="center">Kage</h1>

<p align="center">
  <a href="https://github.com/bitbytelabio/kage/actions/workflows/ci.yml"><img src="https://github.com/bitbytelabio/kage/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/bitbytelabio/kage/releases/latest"><img src="https://img.shields.io/github/v/release/bitbytelabio/kage" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/bitbytelabio/kage" alt="License"></a>
</p>

<p align="center">
  Kage (影) is an open-source intercepting proxy and web security toolkit in Rust, built for security engineers and their coding agents on macOS and Linux.
</p>

<p align="center">
  <a href="https://kage.bitbytelab.io/">Website</a> ·
  <a href="docs/guide/README.md">Guide</a> ·
  <a href="https://kage.bitbytelab.io/#demo">Demo video</a> ·
  <a href="https://github.com/bitbytelabio/kage/releases">Releases</a>
</p>

<p align="center">
  <img src="docs/images/history.png" alt="Kage desktop app showing captured HTTP history, request and response panes, and session filtering" width="100%">
</p>

## Why Kage

**Built for coding agents.** Claude Code, Codex, omp, and other agents drive Kage through a CLI with NDJSON output and stable exit codes (`0`–`9`), an installable skill file (`kage skill install`), and a built-in stdio MCP server (`kage mcp`). With `kage scope enforce true`, an agent's sends go only to hosts in the scope; every call that sends or changes something is written to an audit log; vault values and credential headers are masked in the views an agent reads.

**One project for the person and the agent.** The desktop app and the CLI attach to the same `kaged` daemon and project directory. Browse and inspect in the app while an agent runs from the shell against the same traffic, issues, and browser profiles:

```sh
kage --data @gui ls --status 5xx --fields id,m,url,s,len
```

The project can also live on another machine: the app opens it over SSH with your own keys and `~/.ssh/config`, and `kaged` opens no network port for it.

<p align="center">
  <img src="docs/images/projects.png" alt="Kage desktop project list, shared with the CLI, with the form that connects to a remote daemon over SSH" width="100%">
</p>

**Several testing tools in one binary.** Capture proxy, Repeater with diffs, Intruder (with single-packet and HTTP/3 attacks), 52-check active scanner, passive scanner, crawler, Interactsh OAST client, authorization matrix, and anti-detect browser profiles with a vault-synced passkey authenticator:

```sh
kage browser new alice               # downloads the browser on first use
kage browser open alice https://app.example.com --headed
```

<p align="center">
  <img src="docs/images/browser.png" alt="Kage browser profiles view managing Chrome profiles routed through the capture proxy with passkey sync" width="100%">
</p>

**Browser-exact fingerprints and proved security logic.** Release binaries replay each client's TLS, HTTP/2, QUIC, and HTTP/3 fingerprint upstream (or impersonate 11 embedded browser profiles), directly or through HTTP, SOCKS and WireGuard upstreams with failover and rotation. Security-critical decisions — HTTP/1 body lengths, padded HTTP/2 data bounds, QUIC and QPACK number decoding, DNS names, IP address classification, timing/SQLi/race verdicts, and secret-masking spans — are proved with Verus (`scripts/verus.sh`).

## Try it in a minute

Install the CLI (macOS Apple silicon or Linux x86_64/aarch64 glibc; desktop options are under [Install](#install)):

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
```

Route a shell through Kage, send a request, list it, and replay it with an extra header:

```sh
eval "$(kage env)"
curl -s https://example.com > /dev/null
kage ls --fields id,m,url,s,len
kage send ID --set-header 'X-Test: 1' --diff ID --show 512   # ID from the list
```

`eval "$(kage env)"` starts `kaged` on demand, sets proxy variables with a session tag, and configures CA trust for curl, Python, and Node.

## Give it to your agent

Install the bundled skill for your agent, or expose Kage as an MCP server (default `--tools lean` registers 14 typed tools plus `exec`, `ref`, `call`, and session tools):

```sh
kage skill install --target claude   # or: omp, agents
kage mcp                             # stdio MCP server (--tools lean|core|all)
```

Example session with scope enforcement enabled:

```sh
eval "$(kage env)"
kage scope add http://127.0.0.1:18081
kage scope enforce true
kage ls --fields id,m,url,s,len
# {"id":"1798816026-c59d8372","m":"GET","url":"http://127.0.0.1:18081/api/items/2","s":200,"len":52}
# {"meta":{"total":1,"hidden":0,"scope":"in"}}
kage send 1798816026-c59d8372 --set-header 'X-Test: 1' --diff 1798816026-c59d8372
# {"id":"1798816026-c59d8373","url":"http://127.0.0.1:18081/api/items/2","s":200,"len":51,"ms":1,"mode":"raw","fp":{"words":8,"headers":{"server":"BaseHTTP/0.6 Python/3.14.10"}},"parent":"1798816026-c59d8372","scope":"in","sim":0.75,"diff":{"similarity":0.75,"kind":"json","status_equal":true,"changed":["$.x_test=\"1\"","$.x_test=null"]}}
```

## How Kage compares

| | Kage | Burp Community | Burp Professional | Caido | mitmproxy |
| --- | --- | --- | --- | --- | --- |
| Upstream sees the client's own TLS, HTTP/2, QUIC and HTTP/3 fingerprint | **Yes** | No, Java's TLS | No, Java's TLS | – | No, OpenSSL's TLS |
| Impersonate a browser from `curl` or a script | **11 profiles** | Extension, ciphers only | Extension, ciphers only | – | Addon |
| Requests per second with recording on ([1 KiB, 64 connections](docs/guide/performance.md)) | **8,785** | – | – | – | 1,553 |
| Many browsers at once, each with its own fingerprint, cookies and passkeys | **Yes** | Extension, cookies only | Extension, cookies only | Extension, cookies only | No |
| Intercept HTTP/3 | **Yes** | Extension | Extension | – | **Yes** |
| Single-packet race attacks | **HTTP/2, HTTP/3** | HTTP/2; HTTP/3 by extension | HTTP/2; HTTP/3 by extension | HTTP/2 | No |
| Vault with passkeys and one-time codes, values masked for agents | **Yes** | Extension, codes only | Extension, codes only | – | No |
| CLI and desktop app live on the same project | **Yes** | – | – | – | – |
| MCP server | **Built in** | Extension | **Built in** | Third party | – |
| Scope enforced on what an agent sends, and an audit log | **Both** | Approval per target | Call log | – | No |
| Authorization matrix over several accounts | **Built in** | Extension | Extension | Plugin | No |
| WireGuard as upstream, with failover and rotation | **Yes** | – | – | – | – |
| Security decisions proved with a theorem prover | **Yes** | – | – | – | – |
| Out-of-band server | **Self-hosted or public** | No | **Self-hosted or public** | Paid plans | No |
| Active scanner | 52 checks | No | **Built in, with BChecks** | Plugin | No |
| Extension store | No (Rhai scripts, hooks) | **Yes** | **Yes** | **Yes** | Python addons |
| Windows | WSL only | **Yes** | **Yes** | **Yes** | **Yes** |
| Price | **Free, Apache-2.0** | Free, closed | $499 a year, closed | Free tier, closed | **Free, MIT** |

"–" means the vendor's documentation does not mention it, or that we could not measure it. [Sources for every cell](docs/guide/compare.md), read on 2027-01-01, and [when to choose something else](docs/guide/compare.md#choose-something-else-when).

## What is inside

- [Install & build](docs/guide/install.md) — Homebrew, `install.sh`, desktop app, and building from source.
- [Comparison](docs/guide/compare.md) — Feature-by-feature comparison against Burp Suite, Caido, and mitmproxy, with sources.
- [Performance](docs/guide/performance.md) — Loopback HTTPS benchmarks comparing Kage and mitmproxy.
- [Proxy & network](docs/guide/proxy.md) — Listeners, CA trust, upstream proxies, WireGuard, HTTP/3, DNS, and transparent mode.
- [Traffic & rewriting](docs/guide/traffic.md) — History, query language, Repeater, groups, import/export, Intercept, rewrite rules, hooks, and WebSockets.
- [Testing & APIs](docs/guide/testing.md) — Intruder, Sequencer, active scan, crawl, OAST, authz matrix, gRPC, GraphQL, vault, and browser profiles.
- [Agent CLI & MCP](docs/guide/agents.md) — NDJSON contract, exit codes, `exec`, `watch`, scope, audit log, `kage mcp`, and remote daemons.
- [Projects & sharing](docs/guide/projects.md) — Data directories, `kage project`, `@gui`/`@NAME`, `.kpack` backups, links, environments, and snippets.
- [Fingerprints](docs/guide/fingerprints.md) — TLS, HTTP/2, QUIC, and HTTP/3 mirroring, embedded profiles, and capture scripts ([refresh playbook](docs/browser-profiles.md)).
- [Architecture & proofs](docs/guide/architecture.md) — Workspace crates, design decisions, and Verus proofs.
- [Agent skill](skills/kage/SKILL.md) — Complete task reference bundled with `kage skill install`.

## Install

Release binaries cover macOS Apple silicon (`aarch64-apple-darwin`) and Linux `x86_64` / `aarch64` (glibc).

```sh
# macOS desktop app (bundles kage and kaged)
brew install --cask bitbytelabio/tap/kage-desktop

# macOS CLI only
brew install bitbytelabio/tap/kage

# macOS or Linux CLI only (installs to ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh

# Linux desktop app (kage-desktop, kaged, kage, .desktop entry, icon)
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh -s -- --ui

# From crates.io: builds kage and kaged, without browser fingerprints (see docs/guide/install.md)
cargo install kage-toolkit --locked
```

On macOS you can also open the DMG from the [latest release](https://github.com/bitbytelabio/kage/releases/latest). The macOS app and CLI are signed with a Developer ID and notarized by Apple.

See [docs/guide/install.md](docs/guide/install.md) for installer flags and building from source.

## Authorized use

Use Kage only against systems you own or have permission to test. Captured traffic and the proxy CA private key are sensitive; protect your project data directory and the shared CA directory.

## Contributing

Issues and pull requests are welcome. Run `cargo fmt --all --check`, `cargo clippy`, and `scripts/verus.sh` when changing proof-checked crates (`kage-http`, `kage-quic`, `kage-scope`, `kage-verdict`, `kage-view`). See [docs/guide/architecture.md](docs/guide/architecture.md) and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for parts under other terms.
