#!/usr/bin/env bash
# Derives web and desktop icon files from the rendered 1024 px icon (needs ffmpeg; .icns needs macOS iconutil).
set -euo pipefail
out="$(cd "$(dirname "$0")/../../assets/brand" && pwd)"
src="$out/kage-icon.png"
icons="$out/icons"
mkdir -p "$icons"
scale() { ffmpeg -loglevel error -y -i "$src" -vf "scale=$1:$1:flags=lanczos" "$2"; }
for s in 16 32 48 192 512; do
  scale "$s" "$icons/kage-icon-$s.png"
done
scale 180 "$icons/apple-touch-icon.png"
scale 48 "$icons/favicon.ico"
if command -v iconutil >/dev/null; then
  set_dir="$(mktemp -d)/kage.iconset"
  mkdir -p "$set_dir"
  for s in 16 32 128 256 512; do
    scale "$s" "$set_dir/icon_${s}x${s}.png"
    scale $((s * 2)) "$set_dir/icon_${s}x${s}@2x.png"
  done
  iconutil -c icns "$set_dir" -o "$icons/kage.icns"
fi
echo "wrote $icons"
