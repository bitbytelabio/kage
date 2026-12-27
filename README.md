<p align="center">
  <img src="assets/brand/kage-banner.gif" alt="KAGE — HTTP capture and testing toolkit" width="100%">
</p>

# Kage

[![CI](https://github.com/bitbytelabio/kage/actions/workflows/ci.yml/badge.svg)](https://github.com/bitbytelabio/kage/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/bitbytelabio/kage)](LICENSE)

**A Rust toolkit for capturing and testing HTTP traffic.**

Kage (影, "shadow") brings a recording MITM proxy, traffic history, HAR tools, out-of-band interaction monitoring, and scripted request testing together in one workspace. Use the CLI on its own or embed its libraries in another application.

> Use Kage only against systems you own or are authorized to test. Captured traffic and the proxy CA's private key are sensitive; protect the data directory.

## What it does

| Tool | Purpose |
| --- | --- |
| **Capture proxy** | Record HTTP(S), h2c and HTTP/3 traffic, with upstream proxies (HTTP, SOCKS5/5h, SOCKS4/4a, WireGuard tunnels; per-host routes), SOCKS5 and SOCKS5 UDP listeners, reverse HTTP(S) and QUIC listeners, a recording DNS forwarder (DNS mode), and invisible proxying. Upstream TLS verification, extra CAs and client certificates (mTLS) per host; passthrough and intercept-only host lists. Linux also supports transparent TCP and UDP listeners. |
| **Live traffic control** | Intercept requests, responses and WebSocket messages, narrowed by host, method, URL and Rhai filters; match/replace rules and Rhai tamper hooks on live traffic with a per-exchange trace; live Rhai taps; WebSocket message injection. |
| **Sequencer** | Token randomness analysis: per-position entropy, per-bit effective entropy and FIPS 140-2 tests over tokens collected by a replay job or from history. |
| **History & import/export** | Query recorded exchanges; import or export HAR 1.2; import OpenAPI 3, Swagger 2, Postman v2.1, GraphQL (SDL or introspection) and WSDL as request-only exchanges; export requests as curl, Python or raw HTTP. |
| **Active scan & crawl** | Built-in active checks over every insertion point (SQL injection, reflected XSS, SSTI, path traversal, command injection, XXE, open redirect, SSRF, CRLF; blind cases through OAST) with CWE and remediation; a crawler job (links, forms, scripts, robots.txt, sitemaps; or a browser profile reading the live DOM); findings as SARIF, JSON, Markdown or HTML. |
| **OAST** | Out-of-band probes on an Interactsh server: DNS, HTTP(S), mail, LDAP, FTP and SMB hits, HTTP answers chosen by the URL, hosted files, short names, several domains, and a check of the whole server (`kage oast check`). |
| **Intruder** | Run Turbo Intruder-style request scripts written in Rhai, including HTTP/2, HTTP/3 and gated (single-packet) requests; or marker attacks (sniper, battering ram, pitchfork, cluster bomb) with generators (numbers, dates, character sets, files), payload processing and grep/extract columns. |
| **gRPC** | List, describe and call gRPC, gRPC-Web and Connect services through server reflection, a descriptor set or schema-less protobuf; decode captured gRPC bodies. |
| **GraphQL** | Introspect (with bypass variants), fingerprint the engine, and recover the schema from field suggestions when introspection is off. |
| **Agent CLI** | `kage` verbs and `kage exec` (Rhai) against a per-project daemon, `kaged`: paged NDJSON views, Repeater with diffs, intercept, personas, background jobs (Intruder, active checks, scripts, authz matrix, sequencer), live passive scan and issues, events. Built for coding agents; see [`skills/kage/SKILL.md`](skills/kage/SKILL.md). |
| **Vault** | Test accounts with roles, secrets, HOTP/TOTP/Steam OTP, recovery codes and a software passkey authenticator with raw access; masked output, audited reveals, `{{acct:…}}` placeholders, optional sealing. |
| **Browser profiles** | ShardX anti-detect Chrome profiles routed through the proxy with their own source tag, driven over CDP, with a WebAuthn authenticator synced to the vault. |
| **Assist** | 2Captcha solving with widget detection, test mailboxes (fumi or Interactsh SMTP) with code and link extraction. |
| **Libraries** | Embed capture, HTTP, MITM, rewriting, hooks, scope, OAST, intruder and API client components independently. |

## Install

Release binaries: macOS on Apple silicon (`aarch64-apple-darwin`), Linux on x86_64 and aarch64 (glibc).

### macOS

Desktop app (Kage.app, bundles `kage` and `kaged`):

```sh
brew install --cask bitbytelabio/tap/kage-desktop
```

CLI only (`kage` and `kaged` in `~/.local/bin`):

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
```

### Linux

CLI only:

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
```

Desktop app (`kage-desktop` with `kaged` and `kage`, a `.desktop` entry and the icon):

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh -s -- --ui
```

### Installer options

| Option | Effect |
|---|---|
| `--version V` / `KAGE_VERSION` | Install a given release (`4.0.0` or `v4.0.0`); default is the latest |
| `--prefix DIR` / `KAGE_PREFIX` | Install root (default `~/.local`); binaries go to `DIR/bin` |
| `--no-completions` | Skip the bash, zsh and fish completion scripts |

The installer never edits shell rc files: add `~/.local/bin` to `PATH` if it is missing, then check with `kage --version`.

### Build from source

Needs the Rust toolchain from `rust-toolchain.toml` plus the BoringSSL build deps: `cmake` on macOS (`brew install cmake`), `cmake clang libclang-dev` on Debian/Ubuntu.

```sh
cargo build --release -p kage -p kage-daemon
./target/release/kage --help
```

## Get started

`kage` talks to `kaged`, one daemon per project data directory, which it starts on demand (keep both binaries side by side, or set `KAGED`). Any verb spawns it; to run it in the foreground with listener options instead (by default the proxy listens on `127.0.0.1:8080`, then the port is kept for the project):

```sh
kage proxy
```

Configure your client to use that address as its HTTP proxy. To inspect HTTPS, retrieve the CA certificate path and configure the client to trust that certificate:

```sh
kage ca
```

Trust this CA only in a dedicated testing environment. Stop the proxy with `Ctrl-C` and remove trust when it is no longer needed.

One CA serves every project of the user: `$XDG_STATE_HOME/kage/ca/`, else `~/Library/Application Support/kage/ca/` (macOS) or `~/.local/state/kage/ca/`. Browser profiles trust it through the OS store when it holds the CA, else by SPKI flag:

```sh
kage ca status              # the cert, its SHA-256, and whether the store holds it
kage ca trust               # Linux: the NSS shared DB (needs certutil); also done when a profile starts
kage ca trust --system      # Linux: also the system store (/etc/ssl, update-ca-*; runs sudo)
kage ca trust --keychain    # macOS: the login Keychain, trusted by every app of this user
kage ca untrust [--keychain] [--system] # on Linux, profile starts stop re-adding it until `kage ca trust`
```

Kage stores its index, blobs, vault and daemon state in the nearest `kage-data/` above the working directory (else `./kage-data`). Select another directory with `--data` or `KAGE_DATA`.

## Work with traffic

```sh
# NDJSON rows, then a {"meta": {"total", "hidden", "hidden_hosts", "scope", "next"}} line; pass meta.next as --cursor.
kage ls
kage ls --host example.com --method GET --status 2xx --limit 20
kage show 1796880000-0000002a --part resp --grep token
kage send 1796880000-0000002a --set-header 'X-Test: 1' --diff 1796880000-0000002a
kage history rm --ids 1796880000-0000002a,1796880000-0000002b
# 2-50 requests as one group: sequence, parallel or single_packet (race conditions).
kage http send_group '[{"from":"1796880000-0000002a"},{"from":"1796880000-0000002b"}]' --mode single_packet
kage http profiles                  # browser TLS/HTTP fingerprints: send with --fingerprint profile:<id>

# Export or import HAR 1.2 (every history filter applies to the export).
kage export har example.har --host example.com --status 2xx
kage import har traffic.har
kage import burp items.xml          # Burp "Save items" XML
kage import mitm flows.dump         # mitmproxy flow dump
kage export snippet 1796880000-0000002a --format python

# API descriptions become request-only exchanges, ready for repeater, intruder and scans.
kage import spec openapi.yaml --base-url https://api.example.com
kage import spec schema.graphql --base-url https://example.com/graphql
kage import spec service.wsdl

# Add a SOCKS5 listener or forward through an upstream proxy.
kage proxy --socks5 127.0.0.1:1080
kage proxy --upstream http://127.0.0.1:8888

# Reverse listener (plain or TLS clients, HTTP/1.1 or HTTP/2) in front of one backend.
kage proxy --reverse 127.0.0.1:9443=https://api.example.com

# DNS mode: a forwarding resolver recording each query as an exchange (QUERY dns://name/?type=A).
kage proxy --dns 127.0.0.1:5353

# Or add, list and remove listeners on the running kaged (saved in kage.toml unless --persist false).
kage listen add reverse 127.0.0.1:9443 --target https://api.example.com
kage listen ls
kage listen rm ID

# Network settings, kept in kage-data/kage.toml and applied live.
kage net cert add '*.mtls.example.com' client.pem --key client.key
kage net pass add '*.apple.com'             # never MITMed
kage net route add '*.corp' socks5h://127.0.0.1:1080
kage net wg add us @wg0.conf                # a WireGuard tunnel, shared by every project (~/.kage/wireguard)
kage config set net.upstream wireguard://us # TCP, UDP and HTTP/3; fails, never goes direct, when the tunnel is down
kage net route add '*.jp' 'wireguard://jp,us'                # the next tunnel while one is down
kage net route add '*.example.com' 'wireguard://us,jp?mode=rotate'   # hosts spread over the tunnels
kage net wg ls
kage net invisible true                     # clients redirected by DNS or a hosts file

# Rewrite live traffic, hold only what a Rhai filter selects, analyse session tokens.
kage rewrite add --name no-csp --phase response --del-header Content-Security-Policy
kage hook add --name sign --source @sign.rhai
kage proxy --hook-rpc unix://$HOME/.frida-bridge.sock   # hooks may call local_rpc("sign", #{body: req.body_text}) on your helper
kage icpt on --websocket --filter 'f.method == "POST" && f.path.starts_with("/api/")'
kage ws open wss://app.example.com/ws --from HANDSHAKE_ID   # a socket of Kage's own: ws send / ws close it
kage job start sequencer --from 1796880000-0000002a --cookie SESSIONID --count 1000

# Crawl, scan, report.
kage job start crawl --url https://app.example.com/ --max-pages 500
kage job start scan --host app.example.com --builtin sqli,xss,ssrf
kage job start intruder --from ID --markers '["alice","hunter2"]' --attack cluster_bomb \
  --sets '[["alice","admin"], "file:pw.txt"]' --process '["encode:url"]' --extract '["token=(\\w+)"]'
kage intruder wordlists             # bundled lists, used as --sets '["wordlist:NAME"]'
kage issue report --format sarif --out kage.sarif
kage issue report --format pdf --out report.pdf [--browser PROFILE]   # html printed by a headless profile
```

## Agent CLI

```sh
eval "$(kage env)"                      # proxy with this session's tag, CA trust for curl/python/node
kage ref "send as persona"              # search the API; kage ref --dump prints all of it
kage exec -e 'history.ls(#{host: "t.com", limit: 5}).items'
kage job start intruder --from ID --marker 1 --payloads @ids.txt && kage job wait 1
kage account new alice --gen-password 24 --mailbox new --profile new
kage watch --lines                      # KAGE-EVENT lines: held, tap, oast, mail, job-progress, job-done, issue…
kage scope enforce true                 # refuse sends outside the scope and to private addresses
kage --idempotency-key retry-7 send ID   # a retried call returns the first result
kage audit ls --fn http.                # who sent or changed what
kage job start authz_live --personas alice,bob   # replay new traffic as each persona until `kage job cancel N`
kage oast get HIT_ID                    # one out-of-band hit: whole request and response
kage pack backup                        # <project>/backups/kage-<unix>.kpack (backup.keep, backup.interval_min)
kage environment set staging base https://stg.example.com && kage environment use staging   # {{env:base}} in sends
kage file put users.txt @users.txt      # hosted files; kage snippet save NAME @f.rhai (desktop Scripts tab)
```

Every verb is a registry function (`kage call FUNC '{json}'`, `kage <group> --help`). Exit codes: 0 ok, 1 runtime, 2 usage, 3 not found, 4 daemon unavailable or refused, 5 still running, 6 script error, 7 budget, 8 cancelled, 9 vault sealed. `kage mcp` serves the same API as an MCP server over stdio: typed tools per function (`--tools core|all|NS,…`), `kage://` resources, watch events as notifications and approval prompts before sends (`--approve`); `kaged --control-tcp 127.0.0.1:P` serves it as gRPC and gRPC-Web with a bearer token, for a browser UI or `kage --remote 127.0.0.1:P --token-file <data>/_kaged/control.token` (from another host through `ssh -L P:127.0.0.1:P host`). Projects share data through `kage pack` files and read-only links (`kage link add`, `kage --project NAME`).

## HTTP/3 and QUIC

Kage terminates QUIC with a leaf from its CA, records every HTTP/3 exchange, and forwards it over HTTP/3 (or TCP when the origin has no QUIC). Clients reach it over QUIC in three ways:

```sh
# Reverse listener: clients talk to UDP 127.0.0.1:4433 as if it were the origin.
kage proxy --quic-reverse 127.0.0.1:4433=https://example.com
# SOCKS5 UDP ASSOCIATE: QUIC to any port is intercepted (other UDP is relayed as before).
kage proxy --socks5 127.0.0.1:1080 --socks5-udp
# Linux TPROXY (see below).
kage proxy --transparent-udp 127.0.0.1:1082
```

Browsers never send QUIC through an HTTP or SOCKS proxy, so for a browser behind the HTTP proxy `--upstream-h3 alt-svc` sends requests upstream over HTTP/3 once the origin advertised it (`Alt-Svc: h3`), and `--upstream-h3 force` tries HTTP/3 first for every https origin (falling back to TCP).

### Transparent UDP

The transparent UDP listener needs `CAP_NET_ADMIN` and a TPROXY rule that diverts the traffic to it:

```sh
iptables -t mangle -A PREROUTING -p udp --dport 443 -j TPROXY --on-ip 127.0.0.1 --on-port 1082 --tproxy-mark 0x1/0x1
ip rule add fwmark 0x1 lookup 100 && ip route add local 0.0.0.0/0 dev lo table 100
```

For processes on the same host, mark their packets in `OUTPUT` so they loop back through `PREROUTING`:

```sh
iptables -t mangle -A OUTPUT -p udp --dport 443 -m owner --uid-owner <uid> -j MARK --set-mark 1
iptables -t mangle -A PREROUTING -i lo -p udp -m mark --mark 0x1 -j TPROXY --on-ip 127.0.0.1 --on-port 1082 --tproxy-mark 0x1/0x1
```

Run kage under another uid than `<uid>`, or its own upstream datagrams are diverted too.

## Test APIs

```sh
# gRPC: list services through reflection, print a method's proto, call it.
kage grpc ls https://api.example.com
kage grpc describe acme.v1.Orders/GetOrder --endpoint https://api.example.com
kage grpc call https://api.example.com acme.v1.Orders/GetOrder --message '{"orderId": "2"}'
# Without reflection: schema-less JSON keyed by field number, here over gRPC-Web.
kage grpc call https://api.example.com acme.v1.Orders/GetOrder --wire grpc-web --raw --message '{"1": "2"}'
# Decode a captured body, typed with a descriptor set from the project.
kage grpc decode --base64 AAAAAAQKAmhp --descriptor-set api.pb --message-type acme.v1.Order

# GraphQL: introspection (--import adds every operation to history), engine fingerprint,
# schema recovery from field suggestions.
kage graphql introspect https://api.example.com/graphql --import
kage graphql fingerprint https://api.example.com/graphql
kage graphql recover https://api.example.com/graphql --wordlist words.txt
```

Every request goes through kaged as the session: scope enforcement, the pacer and the request budget apply and the traffic is recorded (origin `api`). Recovery sends only documents that fail validation, so no resolver runs. Schema files and wordlists are read from inside the project.

For the examples above, add `./target/release/` before `kage` or put the binary on your `PATH`. Run `kage proxy --help`, `kage oast listen --help`, `kage grpc --help` or `kage graphql --help` for the available options.

## Browser fingerprint

Built with the `browser-fingerprint` feature (`cargo build --release -p kage --features browser-fingerprint`), the proxy's upstream connections present the client's own fingerprint instead of the proxy's: it parses each client's TLS ClientHello and HTTP/2 connection preface and replays them on a BoringSSL client and an HTTP/2 client (cipher, group and signature-algorithm lists, GREASE, extension order, ALPS, certificate compression, ECH GREASE, trust anchors, SETTINGS order, window update, stream priority and pseudo-header order). Chromium-based browsers behind the proxy keep their exact JA4 and Akamai HTTP/2 fingerprint; other clients (Firefox, curl, Python) get the closest BoringSSL equivalent of theirs, since BoringSSL lacks some of their cipher suites and always sends a few extensions of its own. Request headers reach the upstream in the client's order and, for HTTP/1.1, with the client's name case, with or without the feature.

Over QUIC the same mirroring covers the QUIC ClientHello, the transport parameters (order, values, GREASE), the connection id lengths and the HTTP/3 SETTINGS, stream order and pseudo-header order. With the embedded profiles, Chrome, Edge and Safari match exactly over TCP and QUIC, and Firefox over TCP; a QUIC ClientHello from BoringSSL is TLS 1.3 only, so Firefox's extended_master_secret and renegotiation_info extensions are missing there.

Embedded browser profiles (`crates/kage-engine/profiles`) let a request go out as a browser without one behind the proxy:

```sh
kage fp profiles                                   # list them
kage fp send --profile chrome-windows --http 3 https://quic.browserleaks.com/  # newest Chrome on Windows; chrome-158-windows picks an exact major
kage fp serve --listen '[::]:4433' --out profiles  # capture oracle: HTTPS + HTTP/3 on one port
uv run scripts/fp-capture.py                       # capture Chrome, Firefox, Safari on macOS
uv run scripts/fp-capture.py --remote pc-wsl --browsers chrome,edge,firefox  # Windows via WSL
uv run scripts/fp-capture.py --browsers "" --android emulator-5554 --vphone myphone  # Android Chrome, iOS Safari
uv run scripts/fp-versions.py --vphone myphone      # which profiles trail the stable releases
uv run scripts/fp-diff.py --quic --profile chrome-macos  # live check against Chrome
```

Embedded: Chrome 158/159 (macOS, Windows), Edge 158 (Windows), Firefox 161/162 (macOS) and 162 (Windows), Safari 27 (macOS), Chrome 159 (Android) and Safari 26 (iOS). `<browser>-<os>` (`chrome-macos`) names the newest major, and `kage fp profiles` marks it `latest`; old majors stay selectable by exact id. A mobile profile serves a client whose hello matches it, or a request that names it; it is never the fallback for an unmatched client. Refreshing them is a playbook: [docs/browser-profiles.md](docs/browser-profiles.md).

Building the feature needs CMake, a C++17 compiler and libclang (BoringSSL and its bindings). Without the feature, or with `KAGE_BROWSER_FINGERPRINT=0`, upstream connections use rustls and hyper. `KAGE_FP_DUMP_DIR=<dir>` saves each client's raw ClientHello and first HTTP/2 bytes there, for debugging.

## Workspace

| Crate | Responsibility |
| --- | --- |
| [`kage`](crates/kage) | CLI client of `kaged`, plus standalone tools |
| [`kage-daemon`](crates/kage-daemon) | `kaged`: sessions, events, function registry, exec, jobs, scan, browser and vault services |
| [`kage-rpc`](crates/kage-rpc) | gRPC protocol over a Unix socket, daemon discovery and exit codes |
| [`kage-script`](crates/kage-script) | Function registry and the Rhai exec engine with budgets and `ref` |
| [`kage-view`](crates/kage-view) | Clipping, fencing, redaction and `kage://` handles |
| [`kage-vault`](crates/kage-vault) | Accounts, secrets, OTP, passkey authenticator, packs and imports |
| [`kage-assist`](crates/kage-assist) | 2Captcha client and widget detection, mail parsing, fumi client |
| [`kage-shardx`](crates/kage-shardx) | Fork of the ShardX browser launcher (see its `UPSTREAM.md`) |
| [`kage-browser`](crates/kage-browser) | Browser profiles: CDP client, CA trust, cookies/storage, WebAuthn bridge |
| [`kage-proxy`](crates/kage-proxy) | Proxy listeners, HTTP history store, intercept, rewrite, Repeater and HAR |
| [`kage-http`](crates/kage-http) | HTTP primitives |
| [`kage-quic`](crates/kage-quic) | QUIC packet protection and Initial parsing, HTTP/3 and QPACK |
| [`kage-engine`](crates/kage-engine) | MITM proxy engine and certificate handling |
| [`kage-rewrite`](crates/kage-rewrite) | Request and response rewrite rules |
| [`kage-hook`](crates/kage-hook) | Scriptable traffic hooks |
| [`kage-scope`](crates/kage-scope) | Scope controls |
| [`kage-verdict`](crates/kage-verdict) | Verdicts of timing, SQL injection and race tests |
| [`kage-oast`](crates/kage-oast) | Interactsh client |
| [`kage-intruder`](crates/kage-intruder) | Scripted request engine |
| [`kage-api`](crates/kage-api) | gRPC and GraphQL clients |

`kage-intruder` is derived from PortSwigger Turbo Intruder; see its [`NOTICE`](crates/kage-intruder/NOTICE).