# Design decisions

Decided items. Audits: do not re-raise them unless the decision itself changes.

## DR-1 Capture proxy is transparent

Status: decided

The capture proxy is not gated by `scope.enforce`. `TrafficOptions.scope_gate` stays `None` for the
daemon proxy. That covers every proxied client: the user's browser, kage browser-profile
sub-resources, redirects and XHR, SOCKS5, WireGuard, transparent, DNS and invisible listeners, and
navigations done through `browser.eval` / `browser.cdp`.

Reason: `ScopeGate::route` sees only `host:port`, with no session or flow context. Gating it would
block the operator's own traffic.

Enforcement covers agent-originated egress only:

- `http.send` and every send path;
- jobs (intruder, scan, crawl, sequencer, authz, script);
- persona macros, `grpc.*`, `graphql.*`;
- the `browser.open` URL and crawl page loads;
- the URL in an `icpt.fwd` edit;
- `rewrite.add` `map_remote` / `set_target` targets;
- `ws.send` (the socket's URL);
- the OAST server (DR-2).

Audits: do not re-raise.

## DR-2 OAST server

Status: decided

The OAST server is operator infrastructure: it never has to be in scope. With enforcement on, it is
refused only when it resolves to a non-public address that is not in scope.

The public ProjectDiscovery pool (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`,
`oast.me`) is opt-in via `oast.allow_public=true`. A configured `oast.server` (self-hosted) is used
exclusively; there is no fallback to the public pool.

Audits: do not re-raise.

## DR-3 Host file confinement

Status: decided

Files named by the user or agent (`map_local`, `issue.report --out`, intruder `file:` payloads,
descriptor sets (`grpc.*`, `history.show --proto`), wordlists, HAR/spec/pack files,
`job.start scan --checks`, captcha and QR images, CA and client-certificate files, FUJIN exports)
must be regular files, opened `O_NOFOLLOW` and read bounded, inside the project root:

- the parent of `kage-data/`;
- when the data dir is not named `kage-data`, the data dir itself.

Always refused: kage internals, i.e. the data dir's `_*` entries, `kage.toml`, `scope.toml`,
`links.toml` and `scan/` (names compared ignoring case), the user kage dir and the user CA dir.

Reason: every session, including agent sessions, may name files; the project directory is the only
place they need.

Audits: do not re-raise.

## DR-4 Legacy standalone verbs

Status: decided

`kage grpc|graphql|har|intruder` as standalone verbs were removed. Use the daemon functions instead:
`grpc.*`, `graphql.*` (reached as `kage grpc …` / `kage graphql …`), `kage export har` /
`kage import har`, and `kage job start intruder`.

Reason: one implementation per feature, with scope enforcement, budgets and audit applied.

Audits: do not re-raise.

## DR-5 Hook RPC bridge

Status: decided

`local_rpc(method, params)` lets tamper hooks call a helper process the operator runs (a Frida
bridge, a crypto sidecar). It exists only when the operator starts `kaged` or `kage proxy` with
`--hook-rpc unix:///path.sock`; no environment variable, `kage.toml` key or registry function turns
it on, and the managed daemon `kage` spawns never has it.

- Only tamper hooks on live traffic can call it. `hook.test` dry runs, filters, `codec.*`
  recipes, exec, scan and intruder scripts cannot, so read-only functions stay read-only and
  reaching the helper always takes `hook.add`, a mutating call that approval policies and the
  audit log cover.
- Each call is one JSON-RPC line each way on a fresh connection, bounded by `--hook-rpc-timeout`
  (1 to 10 s, default 2 s) and by the hook's deadline; hook budgets grow by that timeout. At most
  32 calls wait on the helper at once; more fail at once, so a stuck helper cannot exhaust the
  daemon's blocking threads.
- kage does not authenticate the helper: the socket belongs in a directory only the operator can
  write, and the helper should expose only the methods hooks need, since any hook can call any
  method.

Reason: reverse-engineering hooks need the app's own crypto, which only the operator's tooling can
reach, while the agent sandbox stays as it is.

Audits: do not re-raise.

## DR-6 PKCS#11 modules

Status: decided

A PKCS#11 module is native code that `kaged` loads into its own process, so only the operator can
name one: `kaged` (or `kage proxy`) started with `--pkcs11-module /path/module.so` (repeatable).
No environment variable, `kage.toml` key or registry function adds a module, and the managed
daemon `kage` spawns has none.

- At start each path must be absolute and resolve to a regular file; kaged records its canonical
  path and prints `KAGED-PKCS11 module=<path>`.
- `net.cert_add pkcs11_module=…` is refused (`pkcs11_module <path>: not allowed by
  --pkcs11-module`) unless the path resolves to a listed module; the rule stores the canonical
  path.
- Every load checks it again: startup, `config.set net.*`, `vault.unseal` and each `net.*` edit.
  A rule whose module is not listed is skipped with a `net-warning` event.
- kage does not vet the module itself: list only vendor modules in directories only root or the
  operator can write.

Reason: an agent can write files in the project, and ownership or mode checks cannot tell a
vendor module from a library it dropped there; the operator's command line can.

Audits: do not re-raise.

## DR-7 Plugin / Extension SDK & Marketplace

Status: deferred

A dynamic runtime plugin/extension SDK (backend or desktop UI) and an extension marketplace
(analogous to Burp BApp Store, OWASP ZAP Marketplace, or Caido Plugins) are intentionally deferred.

Extensibility is currently covered by:

- sandboxed Rhai scripting across tamper hooks, live taps, traffic filters, Intruder, custom
  active/passive scan checks, `codec.script`, and `kage exec` / script jobs;
- `--hook-rpc unix:///path.sock` (DR-5) for out-of-process Python/Frida/native helpers;
- the gRPC/gRPC-Web daemon API (`kaged`), agent CLI (`kage`), and MCP server (`kage mcp`);
- the compile-time Rust `Addon` trait (`kage-engine`) for library embedders.

Reason: prioritize core built-in features and stability first instead of prematurely freezing a
plugin ABI/UI extension API and maintaining a third-party marketplace ecosystem.

Audits: do not re-raise.

## DR-8 No embedded in-app AI copilot / agent

Status: decided

Kage will not embed an in-app AI copilot, LLM chat, or built-in autonomous agent UI (such as Burp
AI or Caido Shift AI).

Kage's AI integration model is external-agent-first: generic coding and security agents (`omp`,
`agy`, Claude Code, Codex, etc.) drive Kage through:

- the agent-first CLI (`kage` verbs, NDJSON views, deterministic exit codes, `--idempotency-key`,
  `kage exec` Rhai scripts, `kage watch`, `kage skill install` / `SKILL.md`);
- the native MCP server (`kage mcp` over stdio: typed tools, `kage://` resources, subscriptions,
  `--approve` elicitation, MCP tasks).

Reason: users already bring their own preferred general-purpose coding/AI agents; duplicating an
LLM client, model provider config, and agent loop inside Kage adds bloat and lock-in without
beating dedicated agents connected over CLI/MCP.

Audits: do not re-raise.

## DR-9 Cross-platform support for `kage-desktop`

Status: deferred

Cross-platform support (Linux and Windows) for the `kage-desktop` desktop app (`app/`) is
intentionally deferred. `kage-desktop` targets macOS only (`#[cfg(target_os = "macos")]` in
`app/src/main.rs` and `app/Cargo.toml`).

Non-macOS workflows are currently covered by:

- the CLI (`kage`) and daemon (`kaged`), which build and run on Linux (`x86_64` / `aarch64`) as
  well as macOS;
- the gRPC/gRPC-Web daemon API (`kaged`) and MCP server (`kage mcp`).

Reason: focus engineering effort on macOS desktop UI parity, quality, and stability first rather
than maintaining cross-OS windowing, menus, shortcuts, packaging, and UI testing across Linux and
Windows.

Audits: do not re-raise.
