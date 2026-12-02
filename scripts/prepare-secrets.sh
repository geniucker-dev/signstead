#!/usr/bin/env bash
set -euo pipefail
set -C
umask 077

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

need() {
  local tool
  for tool; do
    command -v "$tool" >/dev/null || fail "Required command not found: $tool. No files were changed."
  done
}

check_generation_tools() {
  need openssl mkdir chmod cat python3
  openssl version >/dev/null || fail 'OpenSSL is unavailable. No files were changed.'
  python3 -c 'import os; raise SystemExit(not (callable(os.link) and callable(os.unlink)))' ||
    fail 'Python 3 file publication is unavailable. No files were changed.'
}

# Publish the last file in each layout only after it is complete and readable.
# A competing invocation observes a partial layout or the finished one.
publish_readonly() {
  local path=$1
  shift
  "$@" > "$path.new"
  chmod 0444 "$path.new"
  python3 - "$path" <<'PY'
import os, sys

target = sys.argv[1]
pending = target + ".new"
try:
    os.link(pending, target)
    os.unlink(pending)
except OSError as error:
    sys.exit(f"Could not publish {target}: {error.strerror}. Inspect {pending} before retrying.")
PY
}

database_url_text() {
  printf 'postgres://signstead:'
  cat secrets/postgres_password
  printf '@postgres/signstead'
}

private_file() {
  [[ -f $1 && ! -L $1 && -s $1 && -r $1 ]]
}

key_file() {
  private_file "$1" && [[ $(wc -c < "$1") -eq 32 ]]
}

file_mode() {
  local path=$1
  stat -c '%a' -- "$path" 2>/dev/null || stat -f '%Lp' -- "$path" 2>/dev/null
}

check_secrets_directory() {
  [[ -d secrets && ! -L secrets ]] || fail 'secrets must be a private directory, not a symbolic link.'
  local mode
  need stat
  mode=$(file_mode secrets) || fail 'Cannot inspect permissions on secrets using stat.'
  [[ $mode =~ ^[0-7]{1,4}$ ]] || fail 'Cannot interpret permissions on secrets.'
  (( (8#$mode & 077) == 0 )) ||
    fail 'secrets must have no group or other permissions. Review its host permissions before retrying; no files were changed.'
}

check_pending_file() {
  local path=$1 pending=$1.new
  [[ -e $pending || -L $pending ]] || return 0
  if [[ -f $pending && ! -L $pending && -f $path && ! -L $path && $pending -ef $path ]]; then
    fail "Pending file $pending is a hard link to $path. When no preparation is running, remove only $pending and retry. No files changed."
  fi
  fail "Pending file $pending could not be confirmed as a hard link to $path. Inspect both paths before retrying. No files changed."
}

check_initial_files() {
  private_file secrets/postgres_password || fail 'Missing or invalid secrets/postgres_password. Recover the original file.'
  private_file secrets/database_url ||
    fail 'Missing or unreadable secrets/database_url. Recover the original file or correct its permissions.'
  key_file secrets/signing_kek ||
    fail 'Missing or invalid secrets/signing_kek. Recover the original 32-byte file or correct its permissions.'
}

# Guard the volume selected by this deployment, including renamed and external volumes.
postgres_volume() {
  docker compose config --format json | python3 -c '
import json, sys
config = json.load(sys.stdin)
mount, = (m for m in config["services"]["postgres"]["volumes"]
          if m["target"] == "/var/lib/postgresql/data" and m["type"] == "volume")
name = config["volumes"][mount["source"]]["name"]
if not name:
    sys.exit("No PostgreSQL volume name in Compose configuration.")
print(name)
'
}

[[ -f compose.yaml ]] || fail 'Run from the deployment directory containing compose.yaml.'
if [[ -e secrets || -L secrets ]]; then
  check_secrets_directory
  check_pending_file secrets/database_url
  check_pending_file secrets/signing_kek
  if [[ -d secrets/kek && ! -L secrets/kek ]]; then
    check_pending_file secrets/kek/1.key
    check_pending_file secrets/kek/2.key
  fi
fi

case ${1:-} in
  init)
    need wc
    if [[ -e secrets ]]; then
      [[ -d secrets ]] || fail 'secrets exists and is not a directory.'
      check_initial_files
      printf '%s\n' 'Deployment secrets already exist. No files changed.'
      exit 0
    fi

    need docker python3 tr stat
    file_mode . >/dev/null || fail 'Cannot inspect deployment directory permissions using stat. No files were changed.'
    check_generation_tools
    volume=$(postgres_volume) || fail 'Cannot determine the PostgreSQL volume. No secrets created.'
    volumes=$(docker volume ls --format '{{.Name}}') || fail 'Cannot check PostgreSQL volumes. No secrets created.'
    while IFS= read -r existing; do
      if [[ $existing == "$volume" ]]; then
        fail 'The PostgreSQL volume already exists. Restore the original deployment secrets.'
      fi
    done <<<"$volumes"

    mkdir -m 0700 secrets || fail 'Cannot exclusively create secrets. Inspect the existing directory before retrying.'
    openssl rand -hex 32 | tr -d '\n' > secrets/postgres_password
    publish_readonly secrets/database_url database_url_text
    publish_readonly secrets/signing_kek openssl rand 32
    check_initial_files
    printf '%s\n' 'Deployment secrets created. Save the original KEK offline before starting Compose.'
    ;;
  prepare-kek-directory)
    need wc cmp
    [[ -d secrets ]] || fail 'Recover the original secrets directory first.'
    source=secrets/signing_kek
    ring=secrets/kek
    key_file "$source" || fail 'Recover the original 32-byte secrets/signing_kek first.'
    [[ ! -L $ring ]] || fail 'secrets/kek must not be a symbolic link.'
    if [[ ! -e $ring ]]; then
      check_generation_tools
      mkdir -m 0755 "$ring" || fail 'Cannot exclusively create secrets/kek. Inspect it before retrying.'
      publish_readonly "$ring/1.key" cat "$source"
      publish_readonly "$ring/2.key" openssl rand 32
    fi

    [[ -d $ring ]] && key_file "$ring/1.key" && key_file "$ring/2.key" ||
      fail 'Incomplete or unreadable secrets/kek directory. Restore or inspect the existing version files; none will be replaced.'
    cmp -s -- "$source" "$ring/1.key" ||
      fail 'secrets/kek/1.key differs from the original version 1 file. Neither file was changed.'
    printf '%s\n' 'KEK versions 1 and 2 are present. Check them through Compose before stopping Signstead.'
    ;;
  write-kek-override)
    need docker python3 cat
    merge='Merge the KEK settings into the existing selected Compose files and preserve other service secrets. No override created.'
    for existing in compose.override.yaml compose.override.yml docker-compose.override.yaml docker-compose.override.yml; do
      [[ ! -e $existing && ! -L $existing ]] || fail "$merge"
    done
    config_env=$(docker compose config --environment) || fail 'Cannot determine the current Compose file selection.'
    while IFS= read -r entry; do
      if [[ $entry == COMPOSE_FILE=?* ]]; then fail "$merge"; fi
    done <<<"$config_env"
    if ! docker compose config --format json | python3 -c '
import json, sys
service = json.load(sys.stdin)["services"]["signstead"]
env = service.get("environment", {})
mounts = service.get("secrets", [])
stock = [{"source": name, "target": "/run/secrets/" + name} for name in ("database_url", "signing_kek")]
sys.exit(not (len(mounts) == len(stock) and all(m in mounts for m in stock)
              and env.get("SIGNSTEAD_KEK_FILE") == "/run/secrets/signing_kek"
              and "SIGNSTEAD_KEK_DIR" not in env))
'; then
      fail "$merge"
    fi
    cat > compose.override.yaml <<'YAML'
services:
  signstead:
    environment:
      SIGNSTEAD_KEK_FILE: !reset null
      SIGNSTEAD_KEK_DIR: /run/signstead-kek
    secrets: !override [database_url]
    volumes:
      - type: bind
        source: ./secrets/kek
        target: /run/signstead-kek
        read_only: true
        bind:
          create_host_path: false
YAML
    printf '%s\n' 'Created compose.override.yaml. Run check-kek-directory before stopping Signstead.'
    ;;
  check-kek-directory)
    [[ -d secrets/kek && ! -L secrets/kek ]] || fail 'secrets/kek must already exist as a real directory.'
    need docker python3
    shift
    (( $# > 0 )) || fail 'Specify the required KEK versions, for example: check-kek-directory 1 2'
    docker compose config --format json | python3 -c '
import json, pathlib, sys
service = json.load(sys.stdin)["services"]["signstead"]
env = service.get("environment", {})
directory = "/run/signstead-kek"
mounts = [m for m in service.get("volumes", []) if m["target"] == directory]
legacy = any(s["source"] == "signing_kek" or s.get("target") in
             {"signing_kek", "/run/secrets/signing_kek"} for s in service.get("secrets", []))
legacy |= any(m["target"] == "/run/secrets/signing_kek" for m in service.get("volumes", []))
if (env.get("SIGNSTEAD_KEK_DIR") != directory or "SIGNSTEAD_KEK_FILE" in env or legacy
        or len(mounts) != 1 or mounts[0]["type"] != "bind" or not mounts[0].get("read_only")
        or pathlib.Path(mounts[0]["source"]).resolve() != pathlib.Path("secrets/kek").resolve()):
    sys.exit("The default Compose command does not select the read-only secrets/kek directory.")
print("The default Compose command selects the read-only secrets/kek directory.")
'
    docker compose run --rm --no-deps --pull never -T signstead key check-files "$@"
    ;;
  *)
    fail 'Usage: bash scripts/prepare-secrets.sh {init|prepare-kek-directory|write-kek-override|check-kek-directory VERSION [VERSION ...]}'
    ;;
esac
