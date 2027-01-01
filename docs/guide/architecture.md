# Architecture and proofs

Kage is a Rust workspace (`edition = "2024"`, toolchain `1.101.0` in `rust-toolchain.toml`).

## Workspace layout

| Crate | Responsibility |
| --- | --- |
| `app` (`kage-desktop`) | macOS and Linux desktop app (GPUI via `gpui-kit`) talking to the `kaged` of this machine, or of another one over ssh. |
| `crates/kage` | CLI client of `kaged`, MCP server, and standalone tools (`ca`, `fp`, `oast listen`). |
| `crates/kage-daemon` | `kaged`: sessions, events, function registry, `exec`, jobs, scan, browser, and vault services. |
| `crates/kage-rpc` | gRPC protocol over Unix socket / TCP control port, daemon discovery, project list, and exit codes. |
| `crates/kage-script` | Domain function registry and sandboxed Rhai `exec` engine with budgets and `ref`. |
| `crates/kage-view` | Output clipping, untrusted fencing, redaction spans, and `kage://` handles. |
| `crates/kage-query` | History query language (`--q`) shared by `kaged` and `kage-desktop`. |
| `crates/kage-diff` | Response similarity after masking volatile ids, tokens, and timestamps. |
| `crates/kage-scan` | Passive and active scanners (52 built-in active checks) in sandboxed Rhai. |
| `crates/kage-vault` | Test accounts, masked secrets, OTP algorithms, software passkey authenticator, packs, and imports. |
| `crates/kage-session` | Personas (headers and cookie jar), login macros, and authorization matrix helpers. |
| `crates/kage-assist` | 2Captcha client and widget detection, mail parsing, and fumi client. |
| `crates/kage-shardx` | Fork of the ShardX browser launcher (see `crates/kage-shardx/UPSTREAM.md`). |
| `crates/kage-browser` | Browser profiles: CDP client, CA trust, cookies/storage, and WebAuthn bridge. |
| `crates/kage-proxy` | Listeners (SOCKS5, transparent, WireGuard, DNS, reverse), SQLite/blob history, intercept, rewrite, Repeater, and HAR. |
| `crates/kage-engine` | MITM proxy engine, certificate handling, and browser fingerprint mirroring. |
| `crates/kage-wire` | Byte-faithful HTTP/1 and HTTP/2 wire client shared by Repeater and Intruder. |
| `crates/kage-http` | Shared HTTP primitives: header canonicalization, body lengths and chunk sizes, padded HTTP/2 data bounds, and HPACK. |
| `crates/kage-quic` | QUIC packet protection, client-Initial parsing, HTTP/3, and QPACK. |
| `crates/kage-rewrite` | Request and response match/replace rewrite rules. |
| `crates/kage-hook` | Scriptable Rhai tamper hooks and live traffic filters. |
| `crates/kage-scope` | Normalized targets, reserved-address rules, DNS resolution, and scope enforcement. |
| `crates/kage-verdict` | Verdict logic for timing, SQL injection, and race-condition tests. |
| `crates/kage-oast` | Pure-Rust Interactsh v1 client. |
| `crates/kage-intruder` | Turbo Intruder port in Rust, scripted in Rhai (see `crates/kage-intruder/NOTICE`). |
| `crates/kage-api` | gRPC, gRPC-Web, Connect, and GraphQL clients. |
| `crates/kage-mime` | MIME type detection and binary classification. |
| `crates/kage-charset` | HTTP body charset detection and decoding. |
| `crates/kage-sys` | Isolated OS calls requiring `unsafe`, each documented with its soundness proof. |

Workspace lints deny `unsafe_code` everywhere except `kage-sys` and the forked `kage-shardx`.

## Design decisions

Key architectural decisions are recorded in [../decisions.md](../decisions.md) (DR-1 through DR-19), including transparent capture proxying (DR-1), OAST handling (DR-2), host file confinement (DR-3), hook RPC isolation (DR-5), PKCS#11 allow-listing (DR-6), external-agent-first design instead of an embedded AI chat (DR-8), runtime listeners (DR-18), and wire vs original history with `<sensitive>` masking (DR-19).

## Verus proofs

Security-critical logic in five crates is formally verified with [Verus](https://github.com/verus-lang/verus) via `scripts/verus.sh`:

```sh
scripts/verus.sh            # verify all five proof-checked crates
scripts/verus.sh -p CRATE   # verify one crate
```

The script downloads a pinned Verus release (to `~/.cache/verus`), checks its SHA-256, verifies `[package.metadata.verus] verify = true`, and runs `cargo verus focus --locked -- --no-cheating` (which refuses `assume`, `admit`, `external_body`, and `assume_specification`).

| Crate | File(s) | What is proved |
| --- | --- | --- |
| `kage-http` | `framing.rs`, `h2.rs` | The numbers in `Content-Length` and chunk sizes; bounds of data inside padded HTTP/2 frames. |
| `kage-quic` | `varint.rs`, `quic/packet_number.rs`, `qpack/mod.rs`, `qpack/insert_count.rs` | QUIC variable-length integers and packet numbers (RFC 9000 §16, §A.3); QPACK prefixed integers and Required Insert Count (RFC 7541 §5.1, RFC 9204 §4.5.1.1). |
| `kage-scope` | `ip.rs`, `dns_name.rs` | Address classification, reserved/private ranges, CIDR matching, and non-public exemption rules; names in DNS messages (RFC 1035 §4.1.4). |
| `kage-verdict` | `timing.rs`, `sqli.rs`, `race.rs` | Verdict decisions over probe timing, SQLi, and race-condition answers. |
| `kage-view` | `spans.rs` | Union of overlapping redaction spans (a byte is hidden iff it lies inside a match). |

## Third-party code

See [../../NOTICE](../../NOTICE) for components included under other terms (including MIT, dual MIT/Apache-2.0, OFL-1.1, LGPL-3.0, and AGPL-3.0 derived files).
