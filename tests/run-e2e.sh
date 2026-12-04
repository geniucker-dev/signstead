#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
BUN=${BUN:-bun}
runner="$root/tests/$(basename "$0")"
app="$root/target/debug/signstead"

build_e2e() {
  (
    cd "$root/frontend"
    "$BUN" install --frozen-lockfile
    SIGNSTEAD_FRONTEND_OUT_DIR="$1" "$BUN" --bun run build
  )
  cargo build -j 4 --locked
}

missing_artifact() {
  printf 'Missing E2E artifact: %s\n' "$1" >&2
  printf 'Build from the repository root with: (cd frontend && %q install --frozen-lockfile && SIGNSTEAD_FRONTEND_OUT_DIR=%q %q --bun run build) && cargo build -j 4 --locked\n' \
    "$BUN" "$SIGNSTEAD_UI_DIR" "$BUN" >&2
  exit 1
}

validate_e2e_artifacts() (
  shopt -s globstar nullglob
  [[ -x "$app" && -f "$app" ]] || missing_artifact "$app (executable)"
  [[ -d "$root/frontend/node_modules/@playwright/test" ]] ||
    missing_artifact "$root/frontend/node_modules/@playwright/test"
  for area in console auth; do
    [[ -f "$SIGNSTEAD_UI_DIR/$area/$area.html" ]] ||
      missing_artifact "$SIGNSTEAD_UI_DIR/$area/$area.html"
    assets=("$SIGNSTEAD_UI_DIR/$area/assets"/**/*.{js,css,svg})
    (( ${#assets[@]} > 0 )) || missing_artifact "$SIGNSTEAD_UI_DIR/$area/assets (compressed assets)"
    for asset in "${assets[@]}"; do
      for extension in gz br; do
        [[ -f "$asset.$extension" ]] || missing_artifact "$asset.$extension"
      done
    done
  done
)

check_playwright_browser() {
  local headed=0 arg
  for arg in "$@"; do
    [[ "$arg" == --headed ]] && headed=1
  done
  if (( headed == 1 )); then
    if ! (cd "$root/frontend" && "$BUN" --bun -e "
      import fs from 'node:fs';
      import { chromium } from '@playwright/test';
      fs.accessSync(chromium.executablePath(), fs.constants.X_OK);
    ") >/dev/null 2>&1; then
      printf 'Missing E2E artifact: Playwright full Chromium browser\n' >&2
      printf 'Install from the repository root with: (cd frontend && %q --bun run playwright install --no-shell chromium)\n' "$BUN" >&2
      exit 1
    fi
  elif ! (cd "$root/frontend" && "$BUN" --bun -e "
    import fs from 'node:fs';
    import { registry } from 'playwright-core/lib/coreBundle';
    const shell = registry.registry.findExecutable('chromium-headless-shell');
    if (!shell) process.exit(1);
    fs.accessSync(shell.executablePath(), fs.constants.X_OK);
  ") >/dev/null 2>&1; then
    printf 'Missing E2E artifact: Playwright Chromium headless shell\n' >&2
    printf 'Install from the repository root with: (cd frontend && %q --bun run playwright install --only-shell chromium)\n' "$BUN" >&2
    exit 1
  fi
}

new_work_dir() {
  mktemp -d "${SIGNSTEAD_TEST_TMPDIR:-/tmp}/signstead-e2e.XXXXXXXX"
}

has_focus_prerequisites() {
  [[ $OSTYPE == linux* ]] &&
    command -v xvfb-run >/dev/null &&
    command -v xwininfo >/dev/null &&
    command -v python3 >/dev/null &&
    (cd "$root/frontend" && "$BUN" --bun -e "
      import fs from 'node:fs';
      import { chromium } from '@playwright/test';
      try {
        fs.accessSync(chromium.executablePath(), fs.constants.X_OK);
        process.exit(0);
      } catch {
        process.exit(1);
      }
    ") >/dev/null 2>&1
}

run_all() {
  local LC_ALL=C spec base status
  local focus_ready=false
  local -a command
  if [[ ${SIGNSTEAD_E2E_SKIP_BUILD:-0} == 1 ]]; then
    SIGNSTEAD_UI_DIR="${SIGNSTEAD_E2E_UI_DIR:-$root/frontend/dist}"
    [[ "$SIGNSTEAD_UI_DIR" == /* ]] || SIGNSTEAD_UI_DIR="$root/$SIGNSTEAD_UI_DIR"
    validate_e2e_artifacts
  else
    parent_work=$(new_work_dir)
    trap 'rm -rf -- "$parent_work"' EXIT
    export SIGNSTEAD_E2E_UI_DIR="$(cd "$parent_work" && pwd)/ui"
    build_e2e "$SIGNSTEAD_E2E_UI_DIR"
    export SIGNSTEAD_E2E_SKIP_BUILD=1
  fi
  check_playwright_browser
  if has_focus_prerequisites; then
    focus_ready=true
  fi

  for spec in "$root"/frontend/e2e/*.spec.mjs; do
    base=${spec##*/}
    command=("$runner" "e2e/$base" --workers=1)
    if [[ "$base" == console-focus.spec.mjs || "$base" == authorization-native.spec.mjs ]]; then
      if [[ $focus_ready == false ]]; then
        printf 'Skipping E2E spec %s (requires Linux, xvfb-run, xwininfo, python3, and full Playwright Chromium)\n' "$base"
        continue
      fi
      command=(env SIGNSTEAD_X11_FOCUS_DRIVER="$root/frontend/e2e/focus-window.py"
        xvfb-run -a "${command[@]}" --headed)
    fi
    printf 'Running E2E spec %s\n' "$base"
    "${command[@]}" || {
      status=$?
      printf 'E2E spec failed: %s\n' "$base" >&2
      return "$status"
    }
  done
}

if [[ ${1:-} == --all ]]; then
  if (( $# > 1 )); then
    printf 'Usage: %s --all\n' "$0" >&2
    exit 2
  fi
  run_all
  exit
fi

if [[ ${SIGNSTEAD_E2E_SKIP_BUILD:-0} == 1 ]]; then
  export SIGNSTEAD_UI_DIR="${SIGNSTEAD_E2E_UI_DIR:-$root/frontend/dist}"
  [[ "$SIGNSTEAD_UI_DIR" == /* ]] || SIGNSTEAD_UI_DIR="$root/$SIGNSTEAD_UI_DIR"
  validate_e2e_artifacts
  check_playwright_browser "$@"
fi

PG_BIN=${PG_BIN:-$(pg_config --bindir)}
export PG_BIN
work=$(new_work_dir)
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
if [[ ${SIGNSTEAD_E2E_SKIP_BUILD:-0} != 1 ]]; then
  export SIGNSTEAD_UI_DIR="$(cd "$work" && pwd)/ui"
  build_e2e "$SIGNSTEAD_UI_DIR"
  check_playwright_browser "$@"
fi
"$PG_BIN/initdb" -A trust -U signstead -D "$work/pg" >"$work/initdb.log"
"$PG_BIN/pg_ctl" -D "$work/pg" -l "$work/postgres.log" -w start -o "-c listen_addresses='' -k '$work'" >/dev/null
"$PG_BIN/createdb" -h "$work" -U signstead signstead

openssl rand -out "$SIGNSTEAD_KEK_FILE" 32
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=signstead.test \
  -addext 'subjectAltName=DNS:*.signstead.test,DNS:*.independent.test,DNS:*.research.test' -keyout "$SIGNSTEAD_TEST_TLS_KEY" -out "$SIGNSTEAD_TEST_CERT" \
  >"$work/openssl.log" 2>&1
export SIGNSTEAD_TEST_SPKI=$(openssl x509 -in "$SIGNSTEAD_TEST_CERT" -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
"$app" migrate
export SIGNSTEAD_TEST_APP="$app"
"$BUN" frontend/e2e/fixture.mjs >"$work/rp.log" 2>&1 & fixture_pid=$!
for attempt in $(seq 1 50); do
  if curl --silent --fail "http://$SIGNSTEAD_OPS_LISTEN/readyz" >/dev/null &&
     curl --silent --cacert "$SIGNSTEAD_TEST_CERT" --noproxy '*' --connect-to "website.signstead.test:443:127.0.0.1:$SIGNSTEAD_TEST_TLS_PORT" https://website.signstead.test/ >/dev/null; then
    break
  fi
  if [[ $attempt == 50 ]]; then cat "$work/rp.log"; exit 1; fi
  sleep .2
done
printf -v bootstrap_command '%q bootstrap-token' "$app"
export SIGNSTEAD_TEST_CLAIM=$(script -qec "$bootstrap_command" /dev/null | tr -d '\r')
if (( $# == 0 )); then set -- e2e/website.spec.mjs; fi
(cd frontend && "$BUN" --bun run test:e2e "$@")
if script -qec "$bootstrap_command" /dev/null >"$work/reclaim.log" 2>&1; then
  printf 'Bootstrap remained available after claiming\n' >&2
  exit 1
fi
