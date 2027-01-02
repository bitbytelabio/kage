# Kage

Kage (影) is an intercepting proxy and web security toolkit in Rust for security engineers and their coding agents, on macOS and Linux. It captures HTTP, WebSocket, HTTP/2 and HTTP/3, and has a Repeater, an Intruder, active and passive scanners, a crawler and an Interactsh client, all driven from a command line.

This package installs the CLI `kage` and its daemon `kaged`:

```sh
cargo install kage-toolkit --locked
```

Route a shell through Kage, send a request and list it:

```sh
eval "$(kage env)"
curl -s https://example.com > /dev/null
kage ls --fields id,m,url,s,len
```

## What this build leaves out

The [release builds](https://kage.bitbytelab.io/guide/install/) (Homebrew, `install.sh`, a desktop app) need no compiler and have two things this package lacks:

- Browser TLS, HTTP/2, QUIC and HTTP/3 fingerprints: the BoringSSL bindings they need are not on crates.io yet.
- PortSwigger's URL validation bypass and XSS cheat sheets, which have no license that allows publishing them here. The active scanner then runs without the payloads taken from them.

## Links

- [Website and guide](https://kage.bitbytelab.io/)
- [Source, issues and screenshots](https://github.com/bitbytelabio/kage)

The `kage-*` crates this package depends on are its internals: they are released together with it and their APIs change without notice.

Use Kage only against systems you own or have permission to test. Apache-2.0; some bundled files have other licenses, named in the NOTICE file of the [repository](https://github.com/bitbytelabio/kage/blob/main/NOTICE).
