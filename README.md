# Kage

**A Rust toolkit for capturing and testing HTTP traffic.**

Kage brings a recording MITM proxy, traffic history, HAR tools, out-of-band interaction monitoring, and scripted request testing together in one workspace. Use the CLI on its own or embed its libraries in another application.

> Use Kage only against systems you own or are authorized to test. Captured traffic and the proxy CA's private key are sensitive; protect the data directory.

## What it does

| Tool | Purpose |
| --- | --- |
| **Capture proxy** | Record HTTP(S) traffic, with optional upstream proxy, SOCKS5 and SOCKS5 UDP listeners. Linux also supports a transparent TCP listener. |
| **History & HAR** | Query recorded exchanges and import or export HAR 1.2 files. |
| **OAST** | Generate a probe domain and poll an Interactsh server for out-of-band interactions. |
| **Intruder** | Run Turbo Intruder-style request scripts written in Rhai, including HTTP/2 and gated requests. |
| **Libraries** | Embed capture, HTTP, MITM, rewriting, hooks, scope, OAST and intruder components independently. |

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

For the examples above, add `./target/release/` before `kage` or put the binary on your `PATH`. Run `kage proxy --help`, `kage oast --help`, or `kage intruder --help` for the available options.

## Browser fingerprint

Built with the `browser-fingerprint` feature (`cargo build --release -p kage --features browser-fingerprint`), the proxy's upstream connections present the client's own fingerprint instead of the proxy's: it parses each client's TLS ClientHello and HTTP/2 connection preface and replays them on a BoringSSL client and an HTTP/2 client (cipher, group and signature-algorithm lists, GREASE, extension order, ALPS, certificate compression, ECH GREASE, trust anchors, SETTINGS order, window update, stream priority and pseudo-header order). Chromium-based browsers behind the proxy keep their exact JA4 and Akamai HTTP/2 fingerprint; other clients (Firefox, curl, Python) get the closest BoringSSL equivalent of theirs, since BoringSSL lacks some of their cipher suites and always sends a few extensions of its own. Request headers reach the upstream in the client's order and, for HTTP/1.1, with the client's name case, with or without the feature.

Building the feature needs CMake, a C++17 compiler and libclang (BoringSSL and its bindings). Without the feature, or with `KAGE_BROWSER_FINGERPRINT=0`, upstream connections use rustls and hyper. `KAGE_FP_DUMP_DIR=<dir>` saves each client's raw ClientHello and first HTTP/2 bytes there, for debugging.

## Workspace

| Crate | Responsibility |
| --- | --- |
| [`kage`](crates/kage) | Standalone CLI |
| [`kage-capture`](crates/kage-capture) | Capture, storage, replay and HAR |
| [`kage-http`](crates/kage-http) | HTTP primitives |
| [`kage-mitm`](crates/kage-mitm) | MITM proxy and certificate handling |
| [`kage-rewrite`](crates/kage-rewrite) | Request and response rewrite rules |
| [`kage-hook`](crates/kage-hook) | Scriptable traffic hooks |
| [`kage-scope`](crates/kage-scope) | Scope controls |
| [`kage-oast`](crates/kage-oast) | Interactsh client |
| [`kage-intruder`](crates/kage-intruder) | Scripted request engine |

`kage-intruder` is derived from PortSwigger Turbo Intruder; see its [`NOTICE`](crates/kage-intruder/NOTICE).