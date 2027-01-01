#!/bin/sh
# Builds Kage.app from release binaries and packs it into a DMG. The release workflow's desktop job runs it
# after `cargo build --release -p kage -p kage-daemon -p kage-desktop --features kage/browser-fingerprint,kage-daemon/browser-fingerprint`:
#
#   SIGN_IDENTITY="Developer ID Application: …" .github/scripts/package-macos-app.sh <version> <bin-dir> <dmg-path>
#
# Contents/MacOS holds kage-desktop (the bundle executable), kaged and kage; kage-desktop finds kaged as
# its sibling. Contents/Resources holds kage.icns, LICENSE, NOTICE, Inter-OFL.txt and licenses/.
# SIGN_IDENTITY defaults to `-` (ad-hoc): the app is signed but the DMG is not, and neither
# gets a secure timestamp. Notarization happens in the workflow, on the finished DMG.
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <version> <bin-dir> <dmg-path>" >&2
  exit 2
fi

version=$1
bin=$2
dmg=$3
identity=${SIGN_IDENTITY:--}
root=$(cd "$(dirname "$0")/../.." && pwd)

for exe in kage-desktop kaged kage; do
  if [ ! -x "$bin/$exe" ]; then
    echo "missing $bin/$exe" >&2
    exit 1
  fi
done

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/Kage.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/kage-desktop" "$bin/kaged" "$bin/kage" "$app/Contents/MacOS/"
cp "$root/assets/brand/icons/kage.icns" "$app/Contents/Resources/kage.icns"
cp "$root/LICENSE" "$root/NOTICE" "$root/assets/fonts/Inter-OFL.txt" "$app/Contents/Resources/"
chmod 0644 "$app/Contents/Resources/LICENSE" "$app/Contents/Resources/NOTICE" "$app/Contents/Resources/Inter-OFL.txt"
for f in \
  crates/kage-intruder/NOTICE \
  crates/kage-engine/NOTICE \
  crates/kage-shardx/LICENSE \
  crates/kage-charset/LICENSE-MIT \
  crates/kage-intruder/wordlists/LICENSE-SecLists \
  crates/kage-mime/LICENSE-MIT \
  crates/kage-mime/LICENSE-APACHE
do
  mkdir -p "$app/Contents/Resources/licenses/$(dirname "$f")"
  cp "$root/$f" "$app/Contents/Resources/licenses/$f"
  chmod 0644 "$app/Contents/Resources/licenses/$f"
done

# Apple wants purely numeric bundle versions: 4.0.0-beta.4 -> 4.0.0.
short=${version%%-*}
cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Kage</string>
  <key>CFBundleExecutable</key>
  <string>kage-desktop</string>
  <key>CFBundleIconFile</key>
  <string>kage</string>
  <key>CFBundleIdentifier</key>
  <string>io.bitbytelab.kage</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Kage</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$short</string>
  <key>CFBundleVersion</key>
  <string>$short</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.developer-tools</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF
plutil -lint "$app/Contents/Info.plist"

# Helpers first, then the bundle (which signs kage-desktop and seals Contents); no --deep.
set -- --force --options runtime --sign "$identity"
if [ "$identity" != "-" ]; then
  set -- "$@" --timestamp
fi
codesign "$@" "$app/Contents/MacOS/kaged"
codesign "$@" "$app/Contents/MacOS/kage"
codesign "$@" "$app"
codesign --verify --strict --deep --verbose=2 "$app"

ln -s /Applications "$stage/Applications"
rm -f "$dmg"
hdiutil create -volname "Kage $version" -srcfolder "$stage" -fs HFS+ -format UDZO -ov "$dmg"
if [ "$identity" != "-" ]; then
  codesign --force --timestamp --sign "$identity" "$dmg"
fi
hdiutil verify "$dmg"
