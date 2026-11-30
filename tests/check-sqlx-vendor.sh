#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
archives=$(cd -- "${1:?Usage: bash tests/check-sqlx-vendor.sh DIRECTORY_WITH_CRATE_ARCHIVES}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/signstead-sqlx-vendor.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/vendor"

(cd "$archives" && sha256sum --check "$root/patches/sqlx-0.8.6.sha256")
for crate in sqlx-core sqlx-postgres; do
  tar -xf "$archives/$crate-0.8.6.crate" --exclude='*/.cargo_vcs_info.json' -C "$work/vendor"
done
(cd "$work" && patch --batch --fuzz=0 -p1 < "$root/patches/sqlx-0.8.6-exclusive-roots.patch")
diff --recursive --no-dereference "$work/vendor" "$root/vendor"
printf '%s\n' 'Verified vendored SQLx source and licenses against the locked upstream archives and recorded patch.'
