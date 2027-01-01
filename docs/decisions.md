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

Enforcement is a guard against accidents and judges a request by its destination: the host and port
it is sent to, and its path there (path excludes count). It never refuses a request for what its
bytes look like, so request smuggling, pipelining, malformed framing and a spoofed `Host`,
`:authority` or absolute target all pass to an in-scope server. That such bytes can make the server
reach another host is what those tests are for, not a way around the scope.

Audits: do not re-raise.

## DR-2 OAST server

Status: decided

The OAST server is operator infrastructure: it never has to be in scope. With enforcement on, it is
refused only when it resolves to a non-public address that is not in scope.

The public ProjectDiscovery pool (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`,
`oast.me`) is opt-in via `oast.allow_public=true`. A configured `oast.server` (self-hosted) is used
exclusively; there is no fallback to the public pool. A known public server among `oast.domains`
needs `oast.allow_public` too: the operator of a public domain sees the callbacks on it.

Several payload domains of the same server live in `oast.domains` (the server's own host is always
one). Id lengths are the server's `-cidl` and `-cidn`: set both `oast.id_length` and
`oast.nonce_length`, or leave both 0 and kage measures a self-hosted server once before the first
registration and keeps the result per server. When measuring fails (e.g. the server answers every
request with a fixed file) kage uses the defaults and emits an event plus the `oast.check` result
naming the two keys. A saved session whose lengths differ from the server's current lengths is not
resumed.

Hits are stored with their source: a payload hit goes to its probe by nonce, a wildcard hit to a
short probe by name. Shared hits that name no probe (an LDAP log or an SMB capture from a stranger,
FTP) are kept apart, the newest 1000, and shown only when asked for. They prove nothing alone:
strangers scan these ports all day; only the source address, the time or the user name in a
captured hash can link them. Wildcard entries of no probe are only counted.

Audits: do not re-raise.

## DR-3 Host file confinement

Status: decided

Files named by the user or agent (`map_local`, `issue.report --out`, intruder `file:` payloads,
descriptor sets (`grpc.*`, `history.show --proto`), wordlists, HAR/spec/pack files,
`job.start scan --checks`, captcha and QR images, CA and client-certificate files, SATO exports)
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

Status: superseded

`kage-desktop` (`app/`) builds for macOS and Linux (`x86_64` / `aarch64`, X11 and Wayland;
`#[cfg(any(target_os = "macos", target_os = "linux"))]` in `app/src/main.rs` and
`app/Cargo.toml`). Linux releases ship `kage-desktop-<ver>-<target>.tar.gz` with
`bin/{kage-desktop,kaged,kage}`, a `.desktop` file and the icon. Shortcuts use Ctrl on Linux where
macOS uses ⌘; Linux draws no menu bar, the command palette reaches every action.

Windows stays deferred (see DR-10); Windows users run the CLI under WSL.

Audits: do not re-raise.

## DR-10 Windows support for `kaged` / `kage`

Status: deferred

`kaged` and `kage` build and run on Linux and macOS only. Windows needs a named-pipe transport in
`kage-rpc`, a Windows equivalent of `O_NOFOLLOW` for DR-3 path confinement, detached process
spawn, and ACL-based `0600` files. The desktop side is DR-9.

Reason: Linux and macOS cover the supported operator platforms; Windows users run the CLI under
WSL.

Audits: do not re-raise.

## DR-11 Browser Web UI

Status: deferred

`--control-tcp` gRPC-Web stays an API for operator tooling. Kage ships no bundled web frontend.

Reason: the macOS desktop app, the CLI and MCP cover interactive use; a second UI would split
effort.

Audits: do not re-raise.

## DR-12 Desktop connection to a remote `kaged`

Status: decided

The desktop opens projects of other machines in one of two ways:

- over the system's `ssh`: it forwards the remote daemon's Unix socket, runs `kage project ls` and
  `kage project serve` there, and copies files through the same connection;
- through a control port (`kaged --control-tcp`) and its token. This way carries no files.

`kaged` itself still listens on loopback and on its Unix socket only. Host key checks are never
weakened: a host whose key is unknown or has changed is refused. `@gui` and the shared project list
describe this machine only.

Reason: ssh gives authentication, encryption, jump hosts and key handling that Kage would otherwise
have to build.

Audits: do not re-raise.

## DR-13 Real-time multi-user projects and RBAC

Status: deferred

Sharing is `.kpack` export/import and `links.toml`. There is no live multi-user project and no
role-based access control.

Reason: a project has one operator; concurrent editing and permissions are not designed.

Audits: do not re-raise.

## DR-14 PCAP import

Status: deferred

Kage does not import PCAP/PCAPNG captures. HAR, Burp XML (`import.burp`) and mitmproxy dumps
(`import.mitm`) cover imports.

Reason: needs TCP reassembly and TLS key-log decryption for little gain over proxy capture.

Audits: do not re-raise.

## DR-15 Third-party scan-check formats

Status: deferred

Kage does not run Nuclei YAML templates, Burp BChecks or ZAP scripts. Custom checks are Rhai
(`job.start kind=scan checks=…|source=…`).

Reason: each format is its own runtime; this is close to DR-7 plugin territory.

Audits: do not re-raise.

## DR-16 Inline HTML rendering in a native web view

Status: deferred

The message editor's Render mode shows extracted page text plus "Open in browser". Kage does not
embed a native web view.

Reason: an embedded engine runs page scripts inside the tool and adds a large dependency.

Audits: do not re-raise.

## DR-17 DOM Invader-style interactive DOM testing UI

Status: deferred

DOM checks (`dom-xss`, `dom-redirect`, `postmessage`) run through `browser.trace` in active scans.
There is no interactive DOM-testing panel.

Reason: the scan checks cover the findings; an interactive panel duplicates them.

Audits: do not re-raise.

## DR-18 Runtime listeners

Status: decided

`listen.add` binds loopback addresses freely. A non-loopback address needs `public=true`, which
raises the call to `Sends` (MCP approval plus audit). Listeners started by `kaged` flags show as
`source: "cli"` and cannot be removed at runtime. Runtime listeners are ingress, not egress: DR-1
applies (no scope gate).

Reason: keeps the default loopback-only posture while letting operators add listeners without a
restart.

Audits: do not re-raise.

## DR-19 History shows the wire

Status: decided

An exchange is the request the server got and the response it gave. When Intercept, a rewrite rule
or a hook changed a side, the other version (the request as the client sent it, the response as
the client got it) is kept next to it with who changed it; an unedited exchange stores one version
only. Every read, export, replay, scan and evidence path takes the wire unless it names a version
(`version`, or `kage://ex/ID?version=original`). A dropped request, response or WebSocket message
is recorded and marked `dropped`. So is a request an embedder's guard
(`Traffic::set_request_guard`) refused after its head had passed.

What a rule with a sensitive action writes is sent, never stored: `<sensitive>` stands for it in
every version, index, export and trace, and the side is marked `masked`. It is hidden by value too
(6 bytes or more), however JSON, HTML or a URL spells it: in a field a hook copied it to and in the
answer that repeats it, WebSocket messages, events and compressed bodies included. Of a value with
parts (cookies, header parameters, a query, a path, a form, JSON, XML, multipart, a document in a
string) only the parts that are secrets themselves are looked for: those named like a credential,
read word by word (`apiKey`, not `zipcode`), and those that can be nothing else, 32 characters or
more with capitals, small letters and digits mixed in one run. An order id, an address, a date, an
amount or a version the answer shows stays: it is what a finding proves with. A path segment counts
from 8 characters mixed like that or behind `hook` and the like. A part is not looked for when the
client had sent it already; plain words and numbers count only where they stand alone, and so do
values under 6 bytes, in the field the rule writes. What the client itself sent is kept as it came,
also when it follows a redirect that repeats the value; one kage follows is stored and shown without
it. A body that had to be decoded to hide a value is stored decoded; past 64 MiB (streamed: 1 GiB),
or where it does not decode, its end is not kept and the trace or the note says so.

Nothing kage shows holds the value either: replies of replays, Intruder rows, logs and errors, the
requests and answers an Intruder script reads, and messages held in Intercept. A held message goes
out with the value where its placeholder still stands, a renamed header too; a field somebody typed
goes out as typed.

A new request built from such an exchange (replay, scan, Intruder, group, curl copy) starts from
what the client sent. A placeholder left in it is replaced field by field, only where the parent
has it, and the reply names the fields (`put_back`): by the client's value, in a raw request by
what the rules in force write there. That goes only to the origin the rules send the exchange to;
any other gets the client's value, a redirect's too. A placeholder in an edited body or URL is
replaced when it is clear which value belongs there, else the send is refused, in Intercept the
message stays held, and the error says what to send instead. Anything else the
caller wrote goes out as written.

Rows of older stores held the original request of a rule- or hook-edited exchange and only a trace
of the change. They are converted in the background, and before an export or a deletion by host
that covers them. Where the trace lacks a value, the side is marked `original_only`.

What kage adds by itself (`Connection`, a new `Content-Length` after an edited body, proxy
credentials removed) shows in the recorded request and is not marked as an edit.

Reason: an edited response cited as the target's answer is a false finding, and a request that was
never sent does not reproduce one.

Audits: do not re-raise.
