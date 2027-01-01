#!/bin/sh
# Installs Kage from a GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh -s -- --ui
#
# --cli (default) installs kage and kaged; --ui (Linux) installs the desktop app kage-desktop with
# kaged and kage, a .desktop entry and the icon. On macOS install the app with Homebrew:
# brew install --cask bitbytelabio/tap/kage-desktop. Shell rc files are never edited.
set -eu

BASE=${KAGE_INSTALL_BASE_URL:-https://github.com/bitbytelabio/kage/releases/download}
version=${KAGE_VERSION:-}
prefix=${KAGE_PREFIX:-$HOME/.local}
mode=cli
completions=1

usage() {
  cat <<'EOF'
Usage: install.sh [--cli | --ui] [--version V] [--prefix DIR] [--no-completions]

  --cli             Install kage and kaged (default)
  --ui              Install the Linux desktop app (kage-desktop, plus kaged and kage)
  --version V       Release to install, 4.0.0 or v4.0.0 (default: the latest)
  --prefix DIR      Install root (default: ~/.local); binaries go to DIR/bin
  --no-completions  Skip the bash, zsh and fish completion scripts
  -h, --help        Show this help

Environment: KAGE_VERSION, KAGE_PREFIX, KAGE_INSTALL_BASE_URL.
EOF
}

say() { printf '%s\n' "$*" >&2; }
die() {
  say "kage install: $*"
  exit 1
}

while [ "$#" -gt 0 ]; do
  case $1 in
    --cli) mode=cli ;;
    --ui) mode=ui ;;
    --version)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      version=$2
      shift
      ;;
    --version=*) version=${1#--version=} ;;
    --prefix)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      prefix=$2
      shift
      ;;
    --prefix=*) prefix=${1#--prefix=} ;;
    --no-completions) completions=0 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      say "kage install: unknown option $1"
      usage >&2
      exit 2
      ;;
  esac
  shift
done

# fetch URL OUT
fetch() {
  if command -v curl > /dev/null 2>&1; then
    case $1 in
      http://*) curl -fsSL --retry 3 -o "$2" "$1" ;;
      *) curl -fsSL --proto '=https' --retry 3 -o "$2" "$1" ;;
    esac
  elif command -v wget > /dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    die "need curl or wget"
  fi
}

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    die "need sha256sum or shasum"
  fi
}

# check_runs BIN: runs BIN --version; dies naming the cause unless it runs on this system.
check_runs() {
  if err=$("$1" --version 2>&1 > /dev/null); then return 0; fi
  say "kage install: $(basename "$1") $version does not run on this system:"
  printf '%s\n' "$err" | head -n 3 >&2
  case $err in
    *GLIBC_*) say "it needs a newer glibc than this system's ($(ldd --version 2>&1 | head -n 1))" ;;
    *"Permission denied"*) say "$tmp does not allow running programs (noexec?): set TMPDIR to a directory that does" ;;
  esac
  missing=$(ldd "$1" 2> /dev/null | grep 'not found' || true)
  if [ -n "$missing" ]; then
    say "missing shared libraries:"
    say "$missing"
    say "install libxkbcommon-x11-0 libwayland-client0 libvulkan1 libfontconfig1 (Debian/Ubuntu names)"
  fi
  exit 1
}

case $(uname -s) in
  Linux) os=unknown-linux-gnu ;;
  Darwin) os=apple-darwin ;;
  *) die "unsupported OS: $(uname -s)" ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac
if [ "$os" = apple-darwin ] && [ "$arch" = x86_64 ]; then
  die "Kage ships Apple Silicon builds only"
fi
if [ "$os" = unknown-linux-gnu ] && ldd --version 2>&1 | grep -qi musl; then
  die "Kage's Linux builds need glibc"
fi
if [ "$mode" = ui ] && [ "$os" = apple-darwin ]; then
  die "On macOS install the app with Homebrew: brew install --cask bitbytelabio/tap/kage-desktop (CLI only: this script without --ui, or brew install bitbytelabio/tap/kage)"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -z "$version" ]; then
  fetch https://api.github.com/repos/bitbytelabio/kage/releases/latest "$tmp/latest.json" ||
    die "could not resolve the latest release; pass --version"
  version=$(sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' "$tmp/latest.json" | head -n1)
  [ -n "$version" ] || die "could not resolve the latest release; pass --version"
fi
version=${version#v}

if [ "$mode" = ui ]; then
  target=$arch-unknown-linux-gnu
  asset=kage-desktop-$version-$target.tar.gz
else
  asset=kage-$version-$arch-$os.tar.gz
fi
say "Downloading $asset"
if ! fetch "$BASE/v$version/$asset" "$tmp/$asset" ||
  ! fetch "$BASE/v$version/$asset.sha256" "$tmp/$asset.sha256"; then
  die "no $asset in release v$version"
fi
[ "$(sha256 "$tmp/$asset")" = "$(cut -d' ' -f1 "$tmp/$asset.sha256")" ] || die "checksum mismatch for $asset"
mkdir "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x"
# Nothing is written under the prefix unless every binary runs here.
if [ "$mode" = ui ]; then
  for exe in kage-desktop kaged kage; do check_runs "$tmp/x/kage-desktop-$version-$target/bin/$exe"; done
else
  for exe in kage kaged; do check_runs "$tmp/x/$exe"; done
fi

SUDO=
if ! mkdir -p "$prefix/bin" 2> /dev/null || [ ! -w "$prefix/bin" ]; then
  command -v sudo > /dev/null 2>&1 || die "$prefix/bin is not writable and sudo is missing"
  SUDO=sudo
  say "$prefix is not writable; using sudo"
fi
run() { $SUDO "$@"; }

# put SRC DST MODE: atomic per file, so a running kaged keeps its inode.
put() {
  run mkdir -p "$(dirname "$2")"
  run cp "$1" "$2.new.$$"
  run chmod "$3" "$2.new.$$"
  run mv -f "$2.new.$$" "$2"
}

# put_tree SRC DST: copies regular files under SRC into DST preserving subpaths, mode 0644.
put_tree() {
  [ -d "$1" ] || return 0
  (cd "$1" && find . -type f) > "$tmp/docs.list"
  while IFS= read -r rel; do
    rel=${rel#./}
    put "$1/$rel" "$2/$rel" 0644
  done < "$tmp/docs.list"
}

if [ "$mode" = ui ]; then
  src=$tmp/x/kage-desktop-$version-$target
  for exe in kage-desktop kaged kage; do
    put "$src/bin/$exe" "$prefix/bin/$exe" 0755
  done
  put_tree "$src/share/doc/kage" "$prefix/share/doc/kage"
  put "$src/share/icons/hicolor/512x512/apps/kage.png" "$prefix/share/icons/hicolor/512x512/apps/kage.png" 0644
  # Desktop sessions often lack ~/.local/bin on PATH.
  sed "s|^Exec=kage-desktop|Exec=$prefix/bin/kage-desktop|" "$src/share/applications/kage.desktop" > "$tmp/kage.desktop"
  put "$tmp/kage.desktop" "$prefix/share/applications/kage.desktop" 0644
  if command -v update-desktop-database > /dev/null 2>&1; then
    run update-desktop-database "$prefix/share/applications" > /dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache > /dev/null 2>&1; then
    run gtk-update-icon-cache -q -t "$prefix/share/icons/hicolor" > /dev/null 2>&1 || true
  fi
else
  for exe in kage kaged; do
    put "$tmp/x/$exe" "$prefix/bin/$exe" 0755
  done
  for doc in LICENSE NOTICE Inter-OFL.txt; do
    if [ -f "$tmp/x/$doc" ]; then
      put "$tmp/x/$doc" "$prefix/share/doc/kage/$doc" 0644
    fi
  done
  put_tree "$tmp/x/licenses" "$prefix/share/doc/kage/licenses"
fi

installed="$prefix/bin/kage, $prefix/bin/kaged"
[ "$mode" = ui ] && installed="$prefix/bin/kage-desktop, $installed"
zsh_dir=
if [ "$completions" = 1 ]; then
  if ! "$prefix/bin/kage" completions bash > "$tmp/kage.bash" 2> /dev/null; then
    say "warning: this kage has no completions command (needs >= 4.0.0); skipped"
  else
    put "$tmp/kage.bash" "$prefix/share/bash-completion/completions/kage" 0644
    "$prefix/bin/kage" completions zsh > "$tmp/_kage"
    zsh_dir=$prefix/share/zsh/site-functions
    put "$tmp/_kage" "$zsh_dir/_kage" 0644
    "$prefix/bin/kage" completions fish > "$tmp/kage.fish"
    if [ "$prefix" = "$HOME/.local" ]; then
      fish_file=${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/kage.fish
      mkdir -p "$(dirname "$fish_file")"
      cp "$tmp/kage.fish" "$fish_file"
    else
      fish_file=$prefix/share/fish/vendor_completions.d/kage.fish
      put "$tmp/kage.fish" "$fish_file" 0644
    fi
    installed="$installed; completions for bash, zsh and fish ($fish_file)"
  fi
fi

say "Installed kage $version: $installed"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) say "Add $prefix/bin to PATH, e.g. export PATH=\"$prefix/bin:\$PATH\"" ;;
esac
case $zsh_dir in
  "" | /usr/share/* | /usr/local/share/*) ;;
  *) say "zsh: add fpath=($zsh_dir \$fpath) before compinit" ;;
esac
