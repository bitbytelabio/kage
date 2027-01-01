# Contributing

## Setup

```sh
git clone --recurse-submodules https://github.com/bitbytelabio/kage.git
cd kage
```

## Checks

Run the same checks as CI (using the toolchain pinned in `rust-toolchain.toml`) before opening a pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
scripts/verus.sh
cargo deny --all-features check bans licenses sources
zizmor .github/workflows
```

Run the test suite locally (CI does not run it):

```sh
cargo nextest run --workspace --all-features --locked --no-tests=pass
cargo test --workspace --all-features --locked --doc
```

Building `--all-features` compiles BoringSSL (`browser-fingerprint`), which needs `cmake` and `clang`.

`scripts/verus.sh` checks the [Verus](https://github.com/verus-lang/verus) proofs in `verus! { … }` blocks (address and
CIDR decisions and DNS names in `kage-scope`, body lengths in `kage-http`, QPACK and QUIC numbers in `kage-quic`, scan
verdicts in `kage-verdict`, masking spans in `kage-view`). When you change
such code, change its `ensures` only if the behavior is meant to change. Proofs do not cover the code around them: keep its tests.

## Pull requests

- One logical change per pull request; describe what and why.
- Add or update tests for behavior changes.
- Pull requests must pass the `ci-success` check before merge.
