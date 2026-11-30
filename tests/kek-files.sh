#!/usr/bin/env bash
set -euo pipefail
umask 077

app=${1:?Usage: bash tests/kek-files.sh /path/to/signstead}
work=$(mktemp -d /tmp/signstead-kek-files.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
export SIGNSTEAD_KEK_DIR="$work/ring" DATABASE_URL_FILE="$work/absent"
unset SIGNSTEAD_KEK_FILE
mkdir "$SIGNSTEAD_KEK_DIR"
head -c 32 /dev/zero > "$work/expected"
cp "$work/expected" "$SIGNSTEAD_KEK_DIR/2.key"
chmod 0400 "$SIGNSTEAD_KEK_DIR/2.key"
printf 'unrelated\n' > "$SIGNSTEAD_KEK_DIR/README"

check() { "$app" key check-files 2; }
reject() {
  local pending=$1
  if check > "$work/check.log" 2>&1; then
    printf 'Unexpected successful check with %s\n' "$pending" >&2
    exit 1
  fi
  grep -Fq "Pending KEK file $SIGNSTEAD_KEK_DIR/$pending." "$work/check.log"
  cmp "$work/expected" "$SIGNSTEAD_KEK_DIR/2.key"
  [[ $(stat -c '%a' "$SIGNSTEAD_KEK_DIR") == 700 ]]
  [[ $(stat -c '%a' "$SIGNSTEAD_KEK_DIR/2.key") == 400 ]]
}

check
cp "$work/expected" "$SIGNSTEAD_KEK_DIR/1.key.new"
reject 1.key.new
cmp "$work/expected" "$SIGNSTEAD_KEK_DIR/1.key.new"
[[ ! -e "$SIGNSTEAD_KEK_DIR/1.key" ]]
rm -- "$SIGNSTEAD_KEK_DIR/1.key.new"
ln -s absent "$SIGNSTEAD_KEK_DIR/2.key.new"
reject 2.key.new
[[ $(readlink "$SIGNSTEAD_KEK_DIR/2.key.new") == absent ]]
rm -- "$SIGNSTEAD_KEK_DIR/2.key.new"
check
grep -Fxq unrelated "$SIGNSTEAD_KEK_DIR/README"
printf '%s\n' 'PASS: maintenance rejects known pending files and preserves v2-only keys and permissions.'
