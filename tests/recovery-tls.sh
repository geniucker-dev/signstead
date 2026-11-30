#!/usr/bin/env bash
# Run against a locally built Signstead binary as an unprivileged user.
set -euo pipefail
umask 077

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
app=$(realpath -- "${1:?Usage: bash tests/recovery-tls.sh /path/to/signstead}")
pg=${PG_BIN:-/usr/lib/postgresql/17/bin}
ui=${SIGNSTEAD_TEST_UI_DIR:-$repo/frontend/dist}
work=$(mktemp -d /tmp/signstead-restore-tls.XXXXXXXX)
cleanup() {
  if [[ -n ${server_pid:-} ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  for database in source target; do
    "$pg/pg_ctl" -D "$work/$database" -m fast -w stop >/dev/null 2>&1 || true
  done
  if [[ -d $work/gnupg ]]; then GNUPGHOME=$work/gnupg gpgconf --kill gpg-agent >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'printf "Recovery TLS fixture failed at line %s.\n" "$LINENO" >&2' ERR
cd "$work"
[[ -z $(ss -H -lnt '( sport = :19188 or sport = :19184 or sport = :19185 or sport = :19186 )') ]]
mkdir source-sock target-sock tools gnupg archive
for database in source target; do
  "$pg/initdb" --auth-local=trust --auth-host=scram-sha-256 -U operator -D "$database" >"$database-init.log"
done
for ca in a b; do
  openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=Signstead local fixture $ca" -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$ca.key" -out "$ca.crt" 2>/dev/null
done
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=127.0.0.1' \
  -keyout server.key -out server.csr 2>/dev/null
printf '%s\n' 'subjectAltName=IP:127.0.0.1' 'extendedKeyUsage=serverAuth' > server.ext
for ca in a b; do
  openssl x509 -req -in server.csr -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial \
    -days 1 -extfile server.ext -out "server-$ca.crt" 2>/dev/null
done
cp server-a.crt server.crt
cat >target/pg_hba.conf <<'HBA'
local all all trust
hostssl all all 127.0.0.1/32 scram-sha-256
HBA
"$pg/pg_ctl" -D source -l source.log -w start -o "-c listen_addresses='' -p 19187 -k '$work/source-sock'" >/dev/null
"$pg/pg_ctl" -D target -l target.log -w start \
  -o "-h 127.0.0.1 -p 19188 -k '$work/target-sock' -c ssl=on -c ssl_key_file='$work/server.key' -c ssl_cert_file='$work/server.crt'" >/dev/null

src="postgres://operator@localhost:19187/source_db?host=$work/source-sock"
"$pg/createdb" -h "$work/source-sock" -p 19187 -U operator source_db
DATABASE_URL=$src "$app" migrate
source_sql() { "$pg/psql" "$src" -XqAt -v ON_ERROR_STOP=1 "$@"; }
source_sql <<'SQL'
INSERT INTO bootstrap(digest,expires_at) VALUES (decode('abcd','hex'),clock_timestamp()+interval '1 hour');
INSERT INTO console_users(id,email,password_hash,instance_admin)
VALUES (gen_random_uuid(),'admin@example.test','fixture-unused',true);
CREATE TABLE rollback_parent(id int PRIMARY KEY);
CREATE TABLE rollback_child(parent int REFERENCES rollback_parent);
INSERT INTO rollback_parent VALUES (1);
INSERT INTO rollback_child VALUES (1);
SQL
source_fingerprint() {
  source_sql -c "SELECT md5(jsonb_agg(bootstrap.*)::text) FROM bootstrap;
    SELECT md5(jsonb_agg(console_users.*)::text) FROM console_users;
    SELECT count(*) FROM audit_events; SELECT count(*) FROM _sqlx_migrations;"
}
fingerprint=$(source_fingerprint)
printf '%s\n' "$src" > source.url
env DATABASE_URL_FILE="$work/source.url" DATABASE_URL=invalid "$app" migrate
printf 'DATABASE_URL=%s\n' "$src" > .env
export GNUPGHOME="$work/gnupg" FIXTURE_PASSPHRASE="$work/archive-passphrase"
export FIXTURE_GPG=$(command -v gpg)
openssl rand -hex 32 > "$FIXTURE_PASSPHRASE"
cat > tools/gpg <<'SH'
#!/usr/bin/env bash
exec "$FIXTURE_GPG" --batch --pinentry-mode loopback --no-symkey-cache \
  --passphrase-file "$FIXTURE_PASSPHRASE" "$@"
SH
chmod 700 tools/gpg
export PATH="$work/tools:$pg:$PATH"
pg_dump --dbname="$src" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output backup.gpg
# The child table and its data can be loaded; restoring its deferred constraint
# then fails because the archive deliberately omitted the referenced parent.
pg_dump --dbname="$src" --format=custom --no-owner --no-acl --table=rollback_child |
  gpg --symmetric --cipher-algo AES256 --output rollback.gpg

admin_sql() {
  psql -h "$work/target-sock" -p 19188 -U operator -d postgres -XqAt -v ON_ERROR_STOP=1 "$@"
}
make_role() {
  local role=$1 attributes=$2 password=$3
  admin_sql <<SQL
CREATE ROLE "$role" LOGIN $attributes PASSWORD '$password';
SQL
}
maint_password=$(openssl rand -hex 24)
app_password=$(openssl rand -hex 24)
make_role restore-admin CREATEDB "$maint_password"
make_role restore-app '' "$app_password"
admin_sql <<'SQL'
GRANT "restore-app" TO "restore-admin";
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO "restore-admin";
SQL
for host in 127.0.0.1 localhost; do
  printf '%s:19188:postgres:restore-admin:%s\n' "$host" "$maint_password"
  # Explicit target mode requires precise database records.
  for database in recovered failed socket_restore; do
    printf '%s:19188:%s:restore-app:%s\n' "$host" "$database" "$app_password"
  done
done > private.pass
unset maint_password app_password

PGHOST=127.0.0.1 PGPORT=19188 PGDATABASE=recovered PGUSER=restore-app
PGSSLROOTCERT=$work/a.crt PGPASSFILE=$work/private.pass TMPDIR=$work/archive SIGNSTEAD_BIN=$app
export PGHOST PGPORT PGDATABASE PGUSER PGSSLMODE=verify-full PGSSLROOTCERT PGPASSFILE TMPDIR SIGNSTEAD_BIN
unset DATABASE_URL DATABASE_URL_FILE
restore=$repo/scripts/restore-database.sh
reject_roots() {
  local settings=$1 value=$2
  if env "$settings=$value" "$app" --pg-env recovery check-target restore-admin > sqlx-rejected.log 2>&1; then
    printf 'Unexpected SQLx connection for %s=%s\n' "$settings" "${value##*/}" >&2
    exit 1
  fi
  if env "$settings=$value" PGGSSENCMODE=disable PGCONNECT_TIMEOUT=2 \
    psql -Xw -d postgres -U restore-admin -c 'SELECT 1' > libpq-rejected.log 2>&1; then
    printf 'Unexpected libpq connection for %s=%s\n' "$settings" "${value##*/}" >&2
    exit 1
  fi
}
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'not-a-pem' '-----END CERTIFICATE-----' > malformed.pem
printf '%s\n' '# No trust anchors' > empty.pem
reject_roots PGSSLROOTCERT "$work/b.crt"
reject_roots PGSSLROOTCERT "$work/malformed.pem"
reject_roots PGSSLROOTCERT "$work/empty.pem"
reject_roots PGSSLROOTCERT "$work/missing.pem"
reject_roots PGHOST localhost
[[ $(admin_sql -c "SELECT count(*) FROM pg_database WHERE datname='recovered'") == 0 ]]
printf '%s\n' 'PASS real SQLx and libpq rejected other CA, bad/empty/missing roots, and wrong hostname before creation'

if PGDATABASE=failed bash "$restore" "$work/rollback.gpg" restore-admin > rollback.log 2>&1; then
  printf '%s\n' 'Unexpected archive import success' >&2
  exit 1
fi
grep -q 'ALTER TABLE ONLY public.rollback_child' rollback.log
[[ $(admin_sql -d failed -c "SELECT to_regclass('public.rollback_child') IS NULL") == t ]]
printf '%s\n' 'PASS TCP import failed inside the restore transaction; new database remained and imported objects rolled back'

# Run the actual documented block from a private working directory, using
# the documented absolute helper path instead of its repo-relative path.
awk '/^   unset DATABASE_URL DATABASE_URL_FILE$/{copy=1} copy && /^   ```$/{exit} copy{sub(/^   /,"");print}' \
  "$repo/docs/operations.md" | sed 's@bash scripts/restore-database.sh@bash "$FIXTURE_RESTORE"@' > runbook.sh
grep -Fq -- '--pg-env recovery revoke-runtime' runbook.sh
(
  export FIXTURE_RESTORE=$restore BACKUP_FILE=$work/backup.gpg RESTORE_ADMIN_ROLE=restore-admin
  bash runbook.sh
) > restore.log
grep -Fq '"changed":true' restore.log
"$app" --pg-env recovery revoke-runtime > revoke-again.log
grep -Fq '"changed":false' revoke-again.log
[[ $(psql -XqAtw -c 'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()') == t ]]
PGHOST=$work/target-sock PGSSLMODE=disable PGUSER=operator PGDATABASE=socket_restore \
  env -u PGSSLROOTCERT -u PGPASSFILE bash "$restore" "$work/backup.gpg" operator > socket-restore.log
PGHOST=$work/target-sock PGSSLMODE=disable PGUSER=operator PGDATABASE=socket_restore \
  env -u PGSSLROOTCERT -u PGPASSFILE "$app" --pg-env migrate
[[ $(admin_sql -d socket_restore -c 'SELECT count(*) FROM bootstrap') == 1 ]]
printf '%s\n' 'PASS documented TCP exports and restore block, separate roles, revocation retry and explicit Unix socket restore'

legacy="postgres://restore-app@127.0.0.1:19188/recovered?sslmode=verify-full&sslrootcert=$work/a.crt"
DATABASE_URL=$legacy "$app" migrate
printf '%s\n' 'PASS ordinary URL verify-full with an appended CA and ordinary URL_FILE precedence'

openssl rand 32 > key
export SIGNSTEAD_KEK_FILE="$work/key" SIGNSTEAD_UI_DIR="$ui"
export SIGNSTEAD_ADMIN_HOST=admin.example.test SIGNSTEAD_PROJECT_HOSTS=login.example.test
export SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:19184 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:19185 SIGNSTEAD_OPS_LISTEN=127.0.0.1:19186
run_reset() {
  script --return --quiet --command 'exec "$SIGNSTEAD_BIN" --pg-env recovery reset-console admin@example.test' /dev/null
}
if PGSSLROOTCERT=$work/b.crt "$app" --pg-env migrate > /dev/null 2>&1 ||
   PGSSLROOTCERT=$work/b.crt "$app" --pg-env recovery revoke-runtime > /dev/null 2>&1 ||
   PGSSLROOTCERT=$work/b.crt run_reset > /dev/null 2>&1; then
  printf '%s\n' 'A direct recovery command accepted the wrong CA' >&2
  exit 1
fi
run_reset | awk '/https:\/\/admin[.]example[.]test\/console\/recovery#token=/{seen=1} END{exit !seen}'
[[ $(admin_sql -d recovered -c "SELECT count(*) FROM audit_events WHERE action='console.recovery_issued_by_operator'") == 1 ]]
[[ $(source_fingerprint) == "$fingerprint" ]]
"$app" --pg-env serve > serve.log 2>&1 & server_pid=$!
ready() { curl --max-time 3 -fsS "http://$SIGNSTEAD_OPS_LISTEN/readyz" >/dev/null 2>&1; }
wait_ready() {
  for ((attempt=0; attempt<50; attempt++)); do
    if ready; then return 0; fi
    sleep .1
  done
  return 1
}
app_pids() {
  admin_sql -c "SELECT pid FROM pg_stat_activity JOIN pg_stat_ssl USING (pid)
    WHERE datname='recovered' AND usename='restore-app' AND ssl ORDER BY pid"
}
wait_ready
curl -fsS -H 'Host: admin.example.test' "http://$SIGNSTEAD_ADMIN_LISTEN/console" > served.html
grep -q 'Signstead' served.html
first=$(app_pids)
[[ -n $first ]]
cp server-b.crt server.crt
"$pg/pg_ctl" -D target reload >/dev/null
for ((attempt=0; attempt<30; attempt++)); do
  if PGSSLROOTCERT=$work/b.crt psql -XqAtw -c 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep .1
done
PGSSLROOTCERT=$work/b.crt psql -XqAtw -c 'SELECT 1' >/dev/null
admin_sql -c "SELECT pg_terminate_backend(pid, 2000) FROM pg_stat_activity WHERE datname='recovered' AND usename='restore-app'" > terminated.log
grep -qx t terminated.log
if ready; then printf '%s\n' 'Readiness accepted the wrong server CA' >&2; exit 1; fi
[[ -z $(app_pids) ]]
cp server-a.crt server.crt
"$pg/pg_ctl" -D target reload >/dev/null
wait_ready
second=$(app_pids)
[[ -n $second ]]
for pid in $first; do
  if grep -Fxq -- "$pid" <<<"$second"; then exit 1; fi
done
[[ $(source_fingerprint) == "$fingerprint" ]]
[[ -z $(find "$TMPDIR" -mindepth 1 -print -quit) ]]
printf '%s\n' 'PASS reset-console and serve selected the restored target; pool refused B and opened a different physical connection after A returned'
printf '%s\n' 'PASS source fingerprint unchanged, temporary plaintext removed'
