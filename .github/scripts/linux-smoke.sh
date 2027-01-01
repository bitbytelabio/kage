#!/bin/sh
# linux-smoke.sh VERSION DIST: installs the Linux release tarballs in DIST with install.sh, served from a
# local mirror of the release layout, in --cli and --ui mode, and runs the installed binaries.
set -eu

version=$1
dist=$2

work=$(mktemp -d)
server=
cleanup() {
  if [ -n "$server" ]; then kill "$server" 2> /dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$work/mirror/v$version"
cp "$dist"/*.tar.gz "$dist"/*.sha256 "$work/mirror/v$version/"

python3 -m http.server 8765 --bind 127.0.0.1 --directory "$work/mirror" > /dev/null 2>&1 &
server=$!
tries=0
until curl -fsS http://127.0.0.1:8765/ > /dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -ge 50 ]; then
    echo "linux-smoke: the mirror on 127.0.0.1:8765 did not start" >&2
    exit 1
  fi
  sleep 0.1
done

export KAGE_INSTALL_BASE_URL=http://127.0.0.1:8765

check_cli() {
  "$1/kage" --version | grep -Fx "kage $version"
  "$1/kaged" --version | grep -Fx "kaged $version"
  test -n "$("$1/kage" fp profiles)"
}

check_docs() {
  for f in \
    LICENSE \
    NOTICE \
    Inter-OFL.txt \
    licenses/crates/kage-intruder/NOTICE \
    licenses/crates/kage-engine/NOTICE \
    licenses/crates/kage-shardx/LICENSE \
    licenses/crates/kage-charset/LICENSE-MIT \
    licenses/crates/kage-intruder/wordlists/LICENSE-SecLists \
    licenses/crates/kage-mime/LICENSE-MIT \
    licenses/crates/kage-mime/LICENSE-APACHE
  do
    test -f "$1/share/doc/kage/$f"
  done
}

sh ./install.sh --cli --version "$version" --prefix "$work/cli" --no-completions
check_cli "$work/cli/bin"
check_docs "$work/cli"

sh ./install.sh --ui --version "$version" --prefix "$work/ui" --no-completions
# clap answers --version before gpui starts, so no display is needed.
"$work/ui/bin/kage-desktop" --version | grep -Fx "Kage Proxy $version"
check_cli "$work/ui/bin"
check_docs "$work/ui"

echo "linux-smoke: kage $version installs and runs"
