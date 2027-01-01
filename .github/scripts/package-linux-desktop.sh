#!/bin/sh
# Packs the Linux desktop release binaries into a tarball laid out like a prefix. The release workflow's
# desktop-linux job runs it after `cargo build --release -p kage -p kage-daemon -p kage-desktop --features kage/browser-fingerprint,kage-daemon/browser-fingerprint --target <target>`:
#
#   .github/scripts/package-linux-desktop.sh <version> <target> <bin-dir> <out.tar.gz>
#
# bin/ holds kage-desktop, kaged and kage; kage-desktop finds kaged as its sibling.
# share/doc/kage/ holds LICENSE, NOTICE, Inter-OFL.txt and licenses/. Install per user with
#
#   tar -xzf kage-desktop-<version>-<target>.tar.gz --strip-components=1 -C ~/.local
#
# The app needs libxkbcommon-x11-0 libwayland-client0 libvulkan1 libfontconfig1 (X11 or Wayland).
set -eu

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <target> <bin-dir> <out.tar.gz>" >&2
  exit 2
fi

version=$1
target=$2
bin=$3
out=$4
root=$(cd "$(dirname "$0")/../.." && pwd)

for exe in kage-desktop kaged kage; do
  if [ ! -x "$bin/$exe" ]; then
    echo "missing $bin/$exe" >&2
    exit 1
  fi
done

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name="kage-desktop-$version-$target"
dir="$stage/$name"
mkdir -p "$dir/bin" "$dir/share/applications" "$dir/share/doc/kage" "$dir/share/icons/hicolor/512x512/apps"
for exe in kage-desktop kaged kage; do
  cp "$bin/$exe" "$dir/bin/$exe"
  chmod 0755 "$dir/bin/$exe"
done
cp "$root/LICENSE" "$root/NOTICE" "$root/assets/fonts/Inter-OFL.txt" "$dir/share/doc/kage/"
chmod 0644 "$dir/share/doc/kage/LICENSE" "$dir/share/doc/kage/NOTICE" "$dir/share/doc/kage/Inter-OFL.txt"
for f in \
  crates/kage-intruder/NOTICE \
  crates/kage-engine/NOTICE \
  crates/kage-shardx/LICENSE \
  crates/kage-charset/LICENSE-MIT \
  crates/kage-intruder/wordlists/LICENSE-SecLists \
  crates/kage-mime/LICENSE-MIT \
  crates/kage-mime/LICENSE-APACHE
do
  mkdir -p "$dir/share/doc/kage/licenses/$(dirname "$f")"
  cp "$root/$f" "$dir/share/doc/kage/licenses/$f"
  chmod 0644 "$dir/share/doc/kage/licenses/$f"
done
cp "$root/assets/brand/icons/kage-icon-512.png" "$dir/share/icons/hicolor/512x512/apps/kage.png"
cat > "$dir/share/applications/kage.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Kage Proxy
Comment=Intercepting proxy and security testing workbench
Exec=kage-desktop
Icon=kage
Terminal=false
Categories=Development;Network;Security;
StartupWMClass=kage-desktop
EOF

tar -czf "$out" -C "$stage" "$name"
