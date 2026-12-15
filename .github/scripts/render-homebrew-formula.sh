#!/bin/sh
# Prints the Homebrew formula for one kage release (Formula/kage.rb in bitbytelabio/homebrew-tap).
# The release workflow runs it after uploading the CLI tarballs; the shas are the first field of each
# `kage-<version>-<target>.tar.gz.sha256`:
#
#   .github/scripts/render-homebrew-formula.sh <version> <sha-macos-arm64> <sha-linux-arm64> <sha-linux-x86_64>
#
# Each tarball holds `kage` and `kaged`; both go into bin, where kage finds kaged as its sibling.
# URLs spell out the version: Homebrew scans the formula's version from them
# (`brew audit --strict` rejects a redundant `version` line).
set -eu

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <sha-macos-arm64> <sha-linux-arm64> <sha-linux-x86_64>" >&2
  exit 2
fi

sed -e "s/@VERSION@/$1/g" -e "s/@SHA_MACOS_ARM@/$2/" \
  -e "s/@SHA_LINUX_ARM@/$3/" -e "s/@SHA_LINUX_INTEL@/$4/" <<'EOF'
class Kage < Formula
  desc "CLI-first Burp Suite for agents: HTTP capture and testing toolkit"
  homepage "https://github.com/bitbytelabio/kage"
  license "AGPL-3.0-only"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    depends_on arch: :arm64
    on_arm do
      url "https://github.com/bitbytelabio/kage/releases/download/v@VERSION@/kage-@VERSION@-aarch64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_ARM@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/bitbytelabio/kage/releases/download/v@VERSION@/kage-@VERSION@-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_ARM@"
    end
    on_intel do
      url "https://github.com/bitbytelabio/kage/releases/download/v@VERSION@/kage-@VERSION@-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_INTEL@"
    end
  end

  def install
    bin.install "kage", "kaged"
    generate_completions_from_executable(bin/"kage", "completions")
  end

  test do
    assert_equal "kage #{version}", shell_output("#{bin}/kage --version").strip
    assert_path_exists bin/"kaged"
  end
end
EOF
