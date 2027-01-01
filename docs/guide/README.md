# Kage Guide

Reference documentation for Kage (CLI, `kaged` daemon, and `kage-desktop`).

- [Install & build](install.md) — Release binaries, Homebrew, `install.sh` flags, and building from source.
- [Proxy & network](proxy.md) — Listeners, CA trust, upstream proxies, WireGuard, HTTP/3, QUIC, DNS, and transparent mode.
- [Traffic & rewriting](traffic.md) — History, query language, Repeater, groups, wire vs original views, import/export, Intercept, rewrite rules, hooks, taps, and WebSockets.
- [Testing & APIs](testing.md) — Intruder, Sequencer, crawl, active scan, reports, OAST, authorization matrix, gRPC, GraphQL, decoder, comparer, and identity/browser profiles.
- [Agent CLI & MCP](agents.md) — Output contract, exit codes, `kage env`, `exec`, `ref`, `watch`, scope, audit log, `kage plan`, `kage mcp`, and remote daemons.
- [Projects & sharing](projects.md) — Data directories, desktop/CLI sharing (`kage project`, `@NAME`, `@gui`), `.kpack` packs, links, environments, snippets, hosted files, config layers, and daemon control.
- [Browser fingerprints](fingerprints.md) — TLS, HTTP/2, QUIC, and HTTP/3 mirroring, embedded browser profiles, and `kage fp`.
- [Comparison](compare.md) — Feature comparison against Burp Suite, Caido, and mitmproxy, with sources.
- [Performance](performance.md) — Loopback HTTPS benchmarks comparing Kage and mitmproxy.
- [Architecture & proofs](architecture.md) — Workspace crates, design decisions, and Verus proofs.

Related files in the repository:

- [Refreshing browser profiles](../browser-profiles.md) — Playbook for capturing and updating embedded browser profiles.
- [Design decisions](../decisions.md) — DR-1 through DR-19.
- [Agent skill](../../skills/kage/SKILL.md) — Compact task guide installed by `kage skill install`.
