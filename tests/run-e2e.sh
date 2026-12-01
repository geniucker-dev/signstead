#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
BUN=${BUN:-bun}
PG_BIN=${PG_BIN:-$(pg_config --bindir)}
export PG_BIN
work=$(mktemp -d "${SIGNSTEAD_TEST_TMPDIR:-/tmp}/signstead-e2e.XXXXXXXX")
fixture_pid=
cleanup() {
  if [[ -n "$fixture_pid" ]]; then
    kill "$fixture_pid" 2>/dev/null || true
    wait "$fixture_pid" 2>/dev/null || true
  fi
  "$PG_BIN/pg_ctl" -D "$work/pg" -m fast -w stop >/dev/null 2>&1 || true
  if [[ -d "$work/restored-pg" ]]; then
    "$PG_BIN/pg_ctl" -D "$work/restored-pg" -m fast -w stop >/dev/null 2>&1 || true
  fi
  if [[ -d "$work/openpgp" ]]; then
    GNUPGHOME="$work/openpgp" gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  fi
  if [[ ${SIGNSTEAD_TEST_KEEP:-0} == 1 ]]; then
    printf 'Private test artifacts: %s\n' "$work"
  else
    rm -rf -- "$work"
  fi
}
trap cleanup EXIT
export SIGNSTEAD_TEST_ADMIN_PORT=${SIGNSTEAD_TEST_ADMIN_PORT:-17880}
export SIGNSTEAD_TEST_AUTH_PORT=${SIGNSTEAD_TEST_AUTH_PORT:-17881}
export SIGNSTEAD_TEST_OPS_PORT=${SIGNSTEAD_TEST_OPS_PORT:-17882}
export SIGNSTEAD_TEST_DNS_PORT=${SIGNSTEAD_TEST_DNS_PORT:-17553}
export SIGNSTEAD_DOMAIN_DNS="127.0.0.1:$SIGNSTEAD_TEST_DNS_PORT"
export SIGNSTEAD_TEST_TLS_PORT=${SIGNSTEAD_TEST_TLS_PORT:-17443}
export SIGNSTEAD_ADMIN_HOST=admin.signstead.test
export SIGNSTEAD_PROJECT_HOSTS=login-a.signstead.test,login-b.signstead.test
export SIGNSTEAD_ADMIN_LISTEN="127.0.0.1:$SIGNSTEAD_TEST_ADMIN_PORT"
export SIGNSTEAD_AUTH_LISTEN="127.0.0.1:$SIGNSTEAD_TEST_AUTH_PORT"
export SIGNSTEAD_OPS_LISTEN="127.0.0.1:$SIGNSTEAD_TEST_OPS_PORT"
export SIGNSTEAD_KEK_FILE="$work/kek"
export SIGNSTEAD_TEST_KEK_DIR="$work/keyring"
unset SIGNSTEAD_KEK_DIR
mkdir "$SIGNSTEAD_TEST_KEK_DIR"
export SIGNSTEAD_TEST_TLS_KEY="$work/tls.key"
export SIGNSTEAD_TEST_CERT="$work/tls.crt"
export SIGNSTEAD_TEST_RP_DB="$work/rp.sqlite"
export SIGNSTEAD_TEST_FIXTURE_KEY=$(openssl rand -hex 32)
unset DATABASE_URL_FILE
export DATABASE_URL="postgres://signstead@localhost/signstead?host=$work"
export SIGNSTEAD_TEST_RESTORED_DATABASE_URL="postgres://signstead@localhost/signstead_restore?host=$work/restored-socket"
export SIGNSTEAD_TEST_WORK="$work"
export SIGNSTEAD_UI_DIR="$work/ui"
export SIGNSTEAD_FRONTEND_OUT_DIR="$SIGNSTEAD_UI_DIR"
"$PG_BIN/initdb" -A trust -U signstead -D "$work/pg" >"$work/initdb.log"
"$PG_BIN/pg_ctl" -D "$work/pg" -l "$work/postgres.log" -w start -o "-c listen_addresses='' -k '$work'" >/dev/null
"$PG_BIN/createdb" -h "$work" -U signstead signstead

openssl rand -out "$SIGNSTEAD_KEK_FILE" 32
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=signstead.test \
  -addext 'subjectAltName=DNS:*.signstead.test,DNS:*.independent.test,DNS:*.research.test' -keyout "$SIGNSTEAD_TEST_TLS_KEY" -out "$SIGNSTEAD_TEST_CERT" \
  >"$work/openssl.log" 2>&1
export SIGNSTEAD_TEST_SPKI=$(openssl x509 -in "$SIGNSTEAD_TEST_CERT" -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
(cd frontend && "$BUN" install --frozen-lockfile && "$BUN" --bun run build)
cargo build --locked
target/debug/signstead migrate
export SIGNSTEAD_TEST_APP="$root/target/debug/signstead"
"$BUN" frontend/e2e/fixture.mjs >"$work/rp.log" 2>&1 & fixture_pid=$!
for attempt in $(seq 1 50); do
  if curl --silent --fail "http://$SIGNSTEAD_OPS_LISTEN/readyz" >/dev/null &&
     curl --silent --cacert "$SIGNSTEAD_TEST_CERT" --noproxy '*' --connect-to "website.signstead.test:443:127.0.0.1:$SIGNSTEAD_TEST_TLS_PORT" https://website.signstead.test/ >/dev/null; then
    break
  fi
  if [[ $attempt == 50 ]]; then cat "$work/rp.log"; exit 1; fi
  sleep .2
done
export SIGNSTEAD_TEST_CLAIM=$(script -qec "$root/target/debug/signstead bootstrap-token" /dev/null | tr -d '\r')
if (( $# == 0 )); then set -- e2e/website.spec.mjs; fi
(cd frontend && "$BUN" --bun run test:e2e "$@")
if script -qec "$root/target/debug/signstead bootstrap-token" /dev/null >"$work/reclaim.log" 2>&1; then
  printf 'Bootstrap remained available after claiming\n' >&2
  exit 1
fi
