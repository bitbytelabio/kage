#!/bin/sh
# Prints the Homebrew cask for one Kage.app release (Casks/kage-desktop.rb in bitbytelabio/homebrew-tap).
# The release workflow runs it after uploading the DMG; the sha is the first field of
# `Kage-<version>-aarch64-apple-darwin.dmg.sha256`:
#
#   .github/scripts/render-homebrew-cask.sh <version> <sha-dmg>
#
# Kage.app holds kage-desktop, kaged and kage (Contents/MacOS); the cask links kage and kaged into bin
# and generates kage's shell completions. The DMG is signed ad-hoc, so postflight clears quarantine.
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <sha-dmg>" >&2
  exit 2
fi

sed -e "s/@VERSION@/$1/g" -e "s/@SHA@/$2/" <<'EOF'
cask "kage-desktop" do
  version "@VERSION@"
  sha256 "@SHA@"

  url "https://github.com/bitbytelabio/kage/releases/download/v#{version}/Kage-#{version}-aarch64-apple-darwin.dmg"
  name "Kage"
  desc "Intercepting proxy and security testing workbench"
  homepage "https://github.com/bitbytelabio/kage"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on :macos

  app "Kage.app"
  binary "#{appdir}/Kage.app/Contents/MacOS/kage"
  binary "#{appdir}/Kage.app/Contents/MacOS/kaged"
  generate_completions_from_executable "Kage.app/Contents/MacOS/kage", "completions",
                                       base_name: "kage"

  # Ad-hoc signed (no Developer ID): Gatekeeper rejects a quarantined copy.
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/Kage.app"]
  end

  uninstall quit: "io.bitbytelab.kage"

  zap trash: [
    "~/.kage",
    "~/Library/Application Support/kage",
  ]

  caveats <<~EOS
    Kage.app ships the kage and kaged CLIs and links them into #{HOMEBREW_PREFIX}/bin;
    uninstall the kage formula first (brew uninstall kage) if it is installed.
  EOS
end
EOF
