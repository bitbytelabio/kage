# Kage

**A Rust toolkit for capturing and testing HTTP traffic.**

Kage brings a recording MITM proxy, traffic history, HAR tools, out-of-band interaction monitoring, and scripted request testing together in one workspace. Use the CLI on its own or embed its libraries in another application.

> Use Kage only against systems you own or are authorized to test. Captured traffic and the proxy CA's private key are sensitive; protect the data directory.

## What it does

| Tool | Purpose |
| --- | --- |
| **Capture proxy** | Record HTTP(S) and HTTP/3 traffic, with optional upstream proxy, SOCKS5 and SOCKS5 UDP listeners and a reverse QUIC listener. Linux also supports transparent TCP and UDP listeners. |
| **History & HAR** | Query recorded exchanges and import or export HAR 1.2 files. |
| **OAST** | Generate a probe domain and poll an Interactsh server for out-of-band interactions. |
| **Intruder** | Run Turbo Intruder-style request scripts written in Rhai, including HTTP/2, HTTP/3 and gated (single-packet) requests. |
| **gRPC** | List, describe and call gRPC, gRPC-Web and Connect services through server reflection, a descriptor set or schema-less protobuf; decode captured gRPC bodies. |
| **GraphQL** | Introspect (with bypass variants), fingerprint the engine, and recover the schema from field suggestions when introspection is off. |
| **Libraries** | Embed capture, HTTP, MITM, rewriting, hooks, scope, OAST, intruder and API client components independently. |

## Get started

Build the CLI from the repository with the Rust toolchain specified in `rust-toolchain.toml`:

```sh
cargo build --release -p kage
./target/release/kage --help
```

Start the proxy (by default it listens on `127.0.0.1:8080`):

```sh
./target/release/kage proxy
```

Configure your client to use that address as its HTTP proxy. To inspect HTTPS, retrieve the CA certificate path and configure the client to trust that certificate:

```sh
./target/release/kage ca
```

Trust this CA only in a dedicated testing environment. Stop the proxy with `Ctrl-C` and remove trust when it is no longer needed.

Kage stores its index, blobs and CA in `./kage-data` by default. Select another directory with the global `--data` option.

## Work with traffic

```sh
# List recorded exchanges as JSON lines; the total is printed to stderr.
kage history
kage history --host example.com --method GET --page 1 --size 20

# Export or import HAR 1.2.
kage har export --out traffic.har
kage har export --host example.com --out example.har
kage har import traffic.har

# Add a SOCKS5 listener or forward through an upstream proxy.
kage proxy --socks5 127.0.0.1:1080
kage proxy --upstream http://127.0.0.1:8888
```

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
kage grpc https://api.example.com list
kage grpc https://api.example.com describe acme.v1.Orders/GetOrder
kage grpc https://api.example.com call acme.v1.Orders/GetOrder --json '{"orderId": "2"}'
# Without reflection: schema-less JSON keyed by field number, here over gRPC-Web.
kage grpc https://api.example.com --wire grpc-web call acme.v1.Orders/GetOrder --raw --json '{"1": "2"}'

# GraphQL: introspection, engine fingerprint, schema recovery from field suggestions.
kage graphql https://api.example.com/graphql introspect
kage graphql https://api.example.com/graphql fingerprint
kage graphql https://api.example.com/graphql recover --wordlist words.txt
```

Both print JSON; an error prints `{"error": ...}` and exits with status 1. Recovery sends only documents that fail validation, so no resolver runs.

For the examples above, add `./target/release/` before `kage` or put the binary on your `PATH`. Run `kage proxy --help`, `kage oast --help`, `kage intruder --help`, `kage grpc --help` or `kage graphql --help` for the available options.

## Browser fingerprint

Built with the `browser-fingerprint` feature (`cargo build --release -p kage --features browser-fingerprint`), the proxy's upstream connections present the client's own fingerprint instead of the proxy's: it parses each client's TLS ClientHello and HTTP/2 connection preface and replays them on a BoringSSL client and an HTTP/2 client (cipher, group and signature-algorithm lists, GREASE, extension order, ALPS, certificate compression, ECH GREASE, trust anchors, SETTINGS order, window update, stream priority and pseudo-header order). Chromium-based browsers behind the proxy keep their exact JA4 and Akamai HTTP/2 fingerprint; other clients (Firefox, curl, Python) get the closest BoringSSL equivalent of theirs, since BoringSSL lacks some of their cipher suites and always sends a few extensions of its own. Request headers reach the upstream in the client's order and, for HTTP/1.1, with the client's name case, with or without the feature.

Over QUIC the same mirroring covers the QUIC ClientHello, the transport parameters (order, values, GREASE), the connection id lengths and the HTTP/3 SETTINGS, stream order and pseudo-header order. With the embedded profiles, Chrome, Edge and Safari match exactly over TCP and QUIC, and Firefox over TCP; a QUIC ClientHello from BoringSSL is TLS 1.3 only, so Firefox's extended_master_secret and renegotiation_info extensions are missing there.

Embedded browser profiles (`crates/kage-engine/profiles`) let a request go out as a browser without one behind the proxy:

```sh
kage fp profiles                                   # list them
kage fp send --profile chrome-158-windows --http 3 https://quic.browserleaks.com/
kage fp serve --listen '[::]:4433' --out profiles  # capture oracle: HTTPS + HTTP/3 on one port
uv run scripts/fp-capture.py                       # capture Chrome, Firefox, Safari on macOS
uv run scripts/fp-capture.py --remote pc-wsl --browsers chrome,edge,firefox  # Windows via WSL
uv run scripts/fp-diff.py --quic --profile chrome-158-macos  # live check against Chrome
```

Building the feature needs CMake, a C++17 compiler and libclang (BoringSSL and its bindings). Without the feature, or with `KAGE_BROWSER_FINGERPRINT=0`, upstream connections use rustls and hyper. `KAGE_FP_DUMP_DIR=<dir>` saves each client's raw ClientHello and first HTTP/2 bytes there, for debugging.

## Workspace

| Crate | Responsibility |
| --- | --- |
| [`kage`](crates/kage) | Standalone CLI |
| [`kage-proxy`](crates/kage-proxy) | Proxy listeners, HTTP history store, intercept, rewrite, Repeater and HAR |
| [`kage-http`](crates/kage-http) | HTTP primitives |
| [`kage-quic`](crates/kage-quic) | QUIC packet protection and Initial parsing, HTTP/3 and QPACK |
| [`kage-engine`](crates/kage-engine) | MITM proxy engine and certificate handling |
| [`kage-rewrite`](crates/kage-rewrite) | Request and response rewrite rules |
| [`kage-hook`](crates/kage-hook) | Scriptable traffic hooks |
| [`kage-scope`](crates/kage-scope) | Scope controls |
| [`kage-oast`](crates/kage-oast) | Interactsh client |
| [`kage-intruder`](crates/kage-intruder) | Scripted request engine |
| [`kage-api`](crates/kage-api) | gRPC and GraphQL clients |

`kage-intruder` is derived from PortSwigger Turbo Intruder; see its [`NOTICE`](crates/kage-intruder/NOTICE).