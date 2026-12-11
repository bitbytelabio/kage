# Contributing

## Setup

```sh
git clone https://github.com/bitbytelabio/kage.git
cd kage
```

## Checks

Run the same checks as CI before opening a pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --locked --no-tests=pass
cargo test --workspace --all-features --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo deny --all-features check bans licenses sources
(cd brand && bun install --frozen-lockfile && bun run typecheck)
zizmor .github/workflows
```

Building `--all-features` compiles BoringSSL (`browser-fingerprint`), which needs `cmake` and `clang`.

## Pull requests

- One logical change per pull request; describe what and why.
- Add or update tests for behavior changes.
- Pull requests must pass the `ci-success` check before merge.
