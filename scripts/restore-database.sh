#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 2 )); then
  printf '%s\n' 'Usage: bash scripts/restore-database.sh ENCRYPTED_ARCHIVE MAINTENANCE_ROLE' >&2
  exit 2
fi

backup=$1
maintenance=$2
app=${SIGNSTEAD_BIN:-signstead}
if [[ ! -f "$backup" || ! -r "$backup" || ! -s "$backup" ]]; then
  printf '%s\n' 'The encrypted backup must be a readable nonempty file.' >&2
  exit 1
fi
for tool in "$app" psql createdb pg_restore gpg mktemp rm; do
  command -v -- "$tool" >/dev/null || {
    printf 'Required tool is unavailable: %s\n' "$tool" >&2
    exit 1
  }
done

# The Rust preflight owns validation of both connection settings, including
# the future application's password entry before the target exists.
"$app" --pg-env recovery check-target "$maintenance"

libpq() {
  PGCONNECT_TIMEOUT=5 PGGSSENCMODE=disable \
    PGSSLMODE="${PGSSLMODE:-disable}" PGPASSFILE="${PGPASSFILE:-/dev/null}" "$@"
}

libpq psql -X --no-password --dbname=postgres --username="$maintenance" \
  -v ON_ERROR_STOP=1 -qAt -c 'SELECT 1' >/dev/null

# Authenticate the archive before creating a database. Keep the temporary
# plaintext private and avoid decrypting the whole backup twice.
scratch=$(mktemp -d "${TMPDIR:-/tmp}/signstead-restore.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
archive=$scratch/archive
gpg --decrypt -- "$backup" > "$archive"
pg_restore --list "$archive" >/dev/null

libpq createdb --no-password --maintenance-db=postgres \
  --username="$maintenance" --owner="$PGUSER" -- "$PGDATABASE"
"$app" --pg-env recovery check-target
libpq psql -X --no-password -v ON_ERROR_STOP=1 -qAt -c 'SELECT 1' >/dev/null
libpq pg_restore --no-password --exit-on-error --single-transaction \
  --no-owner --no-acl --dbname="$PGDATABASE" "$archive"
