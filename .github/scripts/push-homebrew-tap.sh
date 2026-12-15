#!/bin/sh
# Commits one rendered file into bitbytelabio/homebrew-tap and pushes it (release workflow):
#
#   .github/scripts/push-homebrew-tap.sh <file-in-tap> <rendered-file> <commit-message>
#
# HOMEBREW_TAP_DEPLOY_KEY is the private half of a write deploy key on the tap; without it the script
# warns and exits 0. Concurrent pushes (formula and cask jobs) are retried after a rebase.
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <file-in-tap> <rendered-file> <commit-message>" >&2
  exit 2
fi

if [ -z "${HOMEBREW_TAP_DEPLOY_KEY:-}" ]; then
  echo "::warning::HOMEBREW_TAP_DEPLOY_KEY is not set; $1 in the Homebrew tap was not bumped"
  exit 0
fi
ssh_dir=$(mktemp -d)
chmod 700 "$ssh_dir"
(umask 077; printf '%s\n' "$HOMEBREW_TAP_DEPLOY_KEY" | tr -d '\r' > "$ssh_dir/key")
if ! ssh-keygen -y -P '' -f "$ssh_dir/key" > /dev/null; then
  echo "::error::HOMEBREW_TAP_DEPLOY_KEY is not an unencrypted OpenSSH private key (gh secret set HOMEBREW_TAP_DEPLOY_KEY < key)"
  exit 1
fi
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$ssh_dir/known_hosts"
GIT_SSH_COMMAND="ssh -i $ssh_dir/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$ssh_dir/known_hosts -o StrictHostKeyChecking=yes"
export GIT_SSH_COMMAND
tap=$(mktemp -d)
git clone --depth 1 git@github.com:bitbytelabio/homebrew-tap.git "$tap"
mkdir -p "$(dirname "$tap/$1")"
cp "$2" "$tap/$1"
cd "$tap"
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git add "$1"
if git diff --cached --quiet; then exit 0; fi
git commit -m "$3"
for _ in 1 2 3; do
  git push origin HEAD:main && exit 0
  git pull --rebase origin main
done
echo "::error::could not push the Homebrew tap bump of $1"
exit 1
