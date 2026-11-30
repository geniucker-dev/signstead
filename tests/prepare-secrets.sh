#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
prepare=$root/scripts/prepare-secrets.sh
work=$(mktemp -d /tmp/signstead-secrets-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
cd "$work"
touch compose.yaml
mkdir bin secrets
cat > bin/docker <<'STUB'
#!/usr/bin/env bash
touch called-docker
case "$*" in
  'compose config --format json')
    printf '%s\n' '{"services":{"postgres":{"volumes":[{"type":"volume","source":"postgres","target":"/var/lib/postgresql/data"}]}},"volumes":{"postgres":{"name":"fixture.postgres"}}}'
    ;;
  'volume ls --format {{.Name}}')
    case ${VOLUME_FIXTURE:-} in
      present) printf '%s\n' fixture.postgres ;;
      missing) printf '%s\n' fixture-other-postgres ;;
      *) exit 99 ;;
    esac
    ;;
  *) exit 99 ;;
esac
STUB
chmod +x bin/docker
export PATH="$work/bin:$PATH"

reject() {
  if bash "$prepare" "$@" > rejected.log 2>&1; then
    printf 'Expected %s to fail\n' "$1" >&2
    exit 1
  fi
}

printf 'synthetic-password' > secrets/postgres_password
cp secrets/postgres_password password.original
reject init
cmp secrets/postgres_password password.original
test ! -e secrets/database_url
test ! -e secrets/signing_kek

printf 'postgres://signstead:synthetic-password@postgres/signstead' > secrets/database_url
openssl rand 32 > secrets/signing_kek
chmod 0444 secrets/database_url secrets/signing_kek
cp secrets/database_url url.original
cp secrets/signing_kek v1.original
bash "$prepare" init
cmp secrets/postgres_password password.original
cmp secrets/database_url url.original
cmp secrets/signing_kek v1.original

chmod 0755 secrets
reject init
reject prepare-kek-directory
cmp secrets/signing_kek v1.original
cmp secrets/database_url url.original
cmp secrets/postgres_password password.original
test "$(stat -c '%a' secrets)" = 755
test ! -e secrets/kek
chmod 0700 secrets

mkdir -m 0755 secrets/kek
cp secrets/signing_kek secrets/kek/1.key
reject prepare-kek-directory
cmp secrets/kek/1.key v1.original
test ! -e secrets/kek/2.key
rm secrets/kek/1.key
rmdir secrets/kek

bash "$prepare" prepare-kek-directory
cp secrets/kek/2.key v2.original
bash "$prepare" prepare-kek-directory
cmp secrets/signing_kek v1.original
cmp secrets/kek/1.key v1.original
cmp secrets/kek/2.key v2.original

# Model interruption after publishing the legacy v1 file and the ring v1 file.
for published in secrets/signing_kek secrets/kek/1.key; do
  ln -- "$published" "$published.new"
  for phase in init prepare-kek-directory check-kek-directory; do
    args=("$phase")
    if [[ $phase == check-kek-directory ]]; then args+=(2); fi
    reject "${args[@]}"
    grep -Fq "$published.new is a hard link to $published" rejected.log
    test "$published" -ef "$published.new"
    cmp "$published.new" v1.original
  done
  rm -f -- "$published.new"
done
printf 'unverified pending bytes' > secrets/kek/2.key.new
cp secrets/kek/2.key.new pending.original
reject check-kek-directory 2
grep -Fq 'secrets/kek/2.key.new could not be confirmed' rejected.log
cmp secrets/kek/2.key.new pending.original
cmp secrets/kek/2.key v2.original
rm -- secrets/kek/2.key.new

if (( EUID != 0 )); then
  mkdir pty
  (
    cd pty
    touch compose.yaml
    mkdir incompatible
    printf '%s\n' '#!/usr/bin/env bash' 'exit 1' > incompatible/ln
    chmod +x incompatible/ln
    export PATH="$PWD/incompatible:$PATH"
    export SIGNSTEAD_TEST_PREPARE="$prepare" VOLUME_FIXTURE=missing
    for phase in init prepare-kek-directory; do
      export SIGNSTEAD_TEST_PREPARE_PHASE=$phase
      timeout 15 script -qec 'test -t 0 && exec bash "$SIGNSTEAD_TEST_PREPARE" "$SIGNSTEAD_TEST_PREPARE_PHASE"' /dev/null </dev/null >pty.log
      if grep -Eq 'write-protected|[.]new' pty.log; then cat pty.log >&2; exit 1; fi
    done
    for published in secrets/{database_url,signing_kek,kek/1.key,kek/2.key}; do
      test -s "$published"
      test ! -e "$published.new"
    done
    bash "$prepare" init
    bash "$prepare" prepare-kek-directory
    printf 'PASS: non-root PTY initial setup and rotation left no pending file.\n'
  )
fi

rm secrets/kek/1.key
dd if=/dev/zero of=secrets/kek/1.key bs=32 count=1 status=none
chmod 0444 secrets/kek/1.key
cp secrets/kek/1.key v1.conflicting
reject prepare-kek-directory
cmp secrets/signing_kek v1.original
cmp secrets/kek/1.key v1.conflicting
cmp secrets/kek/2.key v2.original
test ! -e called-docker

# This simulated Docker interface has the volume's actual name. The host
# branch uses no external matcher and must distinguish query failure.
cat > bin/grep <<'STUB'
#!/usr/bin/env bash
exit 127
STUB
chmod +x bin/grep
for scenario in present failure missing; do
  mkdir "$scenario"
  (
    cd "$scenario"
    touch compose.yaml
    export VOLUME_FIXTURE=$scenario
    if [[ $scenario == missing ]]; then
      bash "$prepare" init
      test -s secrets/signing_kek
    else
      reject init
      test ! -e secrets
    fi
    test -e called-docker
  )
done
# Supply every needed command except OpenSSL, without reaching real Docker.
mkdir no-openssl
for tool in bash stat wc docker python3 tr mkdir chmod cat cmp; do
  ln -s "$(command -v "$tool")" "no-openssl/$tool"
done
(
  cd "$work"
  rm -r secrets/kek
  export PATH="$work/no-openssl"
  reject prepare-kek-directory
  test ! -e secrets/kek
  test -s secrets/signing_kek
)
(
  mkdir missing-tool
  cd missing-tool
  touch compose.yaml
  export PATH="$work/no-openssl"
  reject init
  test ! -e secrets
)
mkdir bad-python bad-python-install
cat > bad-python/python3 <<'STUB'
#!/usr/bin/env bash
exit 1
STUB
chmod +x bad-python/python3
(
  export PATH="$work/bad-python:$PATH"
  reject prepare-kek-directory
  test ! -e secrets/kek
  cmp secrets/signing_kek v1.original
  cd bad-python-install
  touch compose.yaml
  reject init
  test ! -e secrets
)
mkdir bad-stat bad-stat-install
cat > bad-stat/stat <<'STUB'
#!/usr/bin/env bash
exit 1
STUB
chmod +x bad-stat/stat
(
  export PATH="$work/bad-stat:$PATH"
  reject prepare-kek-directory
  cmp secrets/signing_kek v1.original
  test ! -e secrets/kek
  cd bad-stat-install
  touch compose.yaml
  reject init
  test ! -e secrets
)
printf '%s\n' 'PASS: reentry and failed attempts preserve existing secret bytes.'
