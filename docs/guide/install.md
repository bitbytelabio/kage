# Install and build

Release binaries are published for macOS on Apple silicon (`aarch64-apple-darwin`) and Linux on `x86_64` and `aarch64` (glibc). Windows users can run the CLI under WSL; native Windows builds are not supported.

## macOS

Desktop app (`Kage.app`, bundles `kage` and `kaged`):

```sh
brew install --cask bitbytelabio/tap/kage-desktop
```

Or download `Kage-<version>-aarch64-apple-darwin.dmg` from the [latest release](https://github.com/bitbytelabio/kage/releases/latest) and drag Kage to Applications. Since 4.2.1 the macOS app and CLI are signed with a Developer ID and notarized by Apple.

CLI only (`kage` and `kaged`):

```sh
brew install bitbytelabio/tap/kage
```

Or install the CLI directly into `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
```

## Linux

CLI only (`kage` and `kaged` in `~/.local/bin`):

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
```

Desktop app (`kage-desktop` with `kaged` and `kage`, a `.desktop` entry, and the icon):

```sh
curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh -s -- --ui
```

Linux desktop binaries need shared libraries such as `libxkbcommon-x11-0`, `libwayland-client0`, `libvulkan1`, and `libfontconfig1` (Debian/Ubuntu package names). `install.sh` checks each binary with `--version` and prints any missing libraries before writing to the prefix.

## From crates.io

[`kage-toolkit`](https://crates.io/crates/kage-toolkit) builds `kage` and `kaged` from source (Rust 1.100 or newer and a C compiler):

```sh
cargo install kage-toolkit --locked
```

This build lacks two things the release binaries have:

- Browser fingerprint mirroring and the `kage fp` profiles: the BoringSSL bindings they need are not on crates.io yet.
- PortSwigger's URL validation bypass and XSS cheat sheets, which have no license that allows publishing them there. The active scanner runs without the payloads taken from them.

## Installer options

| Option | Environment variable | Effect |
| --- | --- | --- |
| `--cli` | | Install `kage` and `kaged` (default). |
| `--ui` | | Install the Linux desktop app plus `kaged` and `kage`. On macOS, use Homebrew. |
| `--version V` | `KAGE_VERSION` | Install a specific release (`4.1.3` or `v4.1.3`); default is latest. |
| `--prefix DIR` | `KAGE_PREFIX` | Install root (default `~/.local`); binaries go to `DIR/bin`. |
| `--no-completions` | | Skip bash, zsh, and fish completion scripts. |

`install.sh` verifies SHA-256 checksums and installs atomically so a running `kaged` keeps its inode. It never edits shell rc files:

- Add `~/.local/bin` to `PATH` if missing, then run `kage --version`.
- For zsh with a non-system prefix, add `fpath=($PREFIX/share/zsh/site-functions $fpath)` before `compinit`.
- To generate completions manually (bash, zsh, fish, elvish, powershell, nushell): `kage completions zsh > ~/.zfunc/_kage`.

## Build from source

Requirements:

- The Rust toolchain pinned in `rust-toolchain.toml` (`1.101.0`, with `rustfmt` and `clippy`).
- BoringSSL build dependencies: `cmake` on macOS (`brew install cmake`), or `cmake clang libclang-dev` and a C++17 compiler on Debian/Ubuntu.
- For the desktop app on Debian/Ubuntu also `pkg-config libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libxcb1-dev libfontconfig-dev libfreetype-dev libvulkan-dev`.

Clone with submodules; the build embeds the data in them (in an existing clone: `git submodule update --init`):

```sh
git clone --recurse-submodules https://github.com/bitbytelabio/kage.git
cd kage
```

Build the CLI and daemon (without browser fingerprint mirroring):

```sh
cargo build --release -p kage-toolkit
./target/release/kage --help
```

Build with browser TLS/HTTP/2/QUIC/HTTP/3 fingerprint mirroring enabled (release binaries include this feature):

```sh
cargo build --release -p kage-toolkit --features browser-fingerprint
```

Without the feature, or with `KAGE_BROWSER_FINGERPRINT=0`, upstream connections use `rustls` and `hyper`.

Build the desktop app (`kage-desktop` in `app/`, macOS and Linux):

```sh
cargo build --release -p kage-toolkit -p kage-desktop --features kage-toolkit/browser-fingerprint
```

Keep `kage` and `kaged` side by side in the same directory, or set `KAGED=/path/to/kaged` so `kage` can spawn the daemon on demand.
