# Operations

[Home](../README.md) · English · [简体中文](operations.zh-CN.md)

## Reset a console administrator

If instance administrators lose access, run the following command in an interactive terminal, replacing `admin@example.org` with the existing instance administrator's email:

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

Open the private 30-minute link to reset the named administrator's password. In normal mode, issuing the link revokes previous console sessions and pending invitations while keeping existing passkeys. If an authenticator is lost or suspected compromised, append `--revoke-passkeys` to immediately revoke existing passkeys, console sessions, pending invitations, and pending member recovery links issued by that administrator, then finish the password reset before enrolling a new authenticator.

For member account recovery, see [Member account recovery](administration.md#member-account-recovery).

## Rotate a project's signing key

Run the operator CLI with the same database and read-only KEK configuration as Signstead. Use the project UUID and choose a fresh UUID as the new key ID. Keep the same key ID when retrying an operation.

```sh
signstead key status PROJECT_UUID
signstead key rotate PROJECT_UUID publish NEW_KID
signstead key rotate PROJECT_UUID activate NEW_KID
signstead key rotate PROJECT_UUID retire OLD_KID
```

After publishing, check that the project's public JWKS contains both keys. Activation opens after the 60-second JWKS freshness window; resuming a paused project restarts this window for any pending key. During the overlap, existing tokens verify with the old public key. Retire the old key only after the CLI's reported retention deadline, which covers old ID token expiry and 60 seconds of clock skew. Configure the edge and relying parties to respect the advertised JWKS freshness deadline.

## Rewrap encrypted storage with a new KEK version

The original `SIGNSTEAD_KEK_FILE` is version 1. For rotation, mount a read-only key directory and set `SIGNSTEAD_KEK_DIR`. Each `VERSION.key` file contains exactly 32 random bytes. Keep each version bound to its original bytes and retain the source copy in offline backup.

Use a maintenance window. Stop pre-0016 servers before the upgrade and keep them stopped during rewrap. Install both versions for the operator CLI, read the current revision from `kek-status`, and run `rewrap` against the same database (for example, moving from version 1 to version 2 at revision 0):

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

Rewrap updates encrypted signing keys, pending DNS challenges, passkey padding, and the active policy in one transaction. On a failed or uncertain attempt, retry with the same source, destination, and revision. After success, the same command verifies the destination without rewriting it while that transition is current. If the revision has moved again, the old command fails; read the new revision and review the current version before deciding on a new operation. For example, after the switch above succeeds, a deliberate rollback with both original files uses `signstead key rewrap 2 1 1`, and a later move from 1 to 2 uses revision 2. Never substitute different bytes under a registered version number.

Restart with the destination key available, check readiness, sign in to a relying party, and confirm any pending TXT handoff. Remove the source from the online mount after verification, back up the database, and retain the matching active KEK version offline. On the first start or rewrap after 0016, an initialized 0014 installation keeps its existing derived passkey padding, while a fresh installation or a direct upgrade from 0013 or earlier generates independent padding once. Existing passkey credentials remain valid across this one-time change, and subsequent rewraps preserve the padding.

### Switch a Compose installation to a version directory

Run these commands from the deployment directory. Keep the outer `secrets` directory private. The bind-mounted subdirectory must be traversable by UID 65532, and each key must be readable by that user. For a new version 2, populate the subdirectory once:

```sh
mkdir -m 0755 secrets/kek
install -m 0444 secrets/signing_kek secrets/kek/1.key
(umask 077; openssl rand -out secrets/kek/2.key 32)
chmod 0444 secrets/kek/2.key
```

Save the following as `compose.kek-dir.yaml` (requires a Docker Compose version that supports `!reset` and `!override`):

```yaml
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
```

Validate the merged configuration, stop Signstead for the maintenance window while leaving PostgreSQL running, and run the rewrap if `kek-status` reports version 1 and revision 0:

```bash
set -e
compose=(docker compose -f compose.yaml -f compose.kek-dir.yaml)
"${compose[@]}" config --quiet
"${compose[@]}" stop signstead
"${compose[@]}" run --rm --no-deps signstead key kek-status
"${compose[@]}" run --rm --no-deps signstead key rewrap 1 2 0
"${compose[@]}" up -d --no-deps --force-recreate signstead
```

Run the internal health checks from [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy) using `"${compose[@]}" exec -T` in place of `docker compose exec -T`, and verify a fresh website sign-in. Keep version 1 offline for older backups and save version 2 for new backups. After checking both offline copies, stop Signstead, remove both `secrets/kek/1.key` and `secrets/signing_kek` from the deployment host, leave `secrets/kek/2.key` in place, recreate the service with the override, and repeat the health and sign-in checks. Include the override in subsequent Compose starts; a plain container restart keeps the old environment and mounts.

## Restore an instance from backup

Take a daily encrypted PostgreSQL archive during a write pause so the database and recorded KEK version agree. Record its timestamp, Signstead version, and active KEK version from `signstead key kek-status`. Save the matching original KEK bytes offline, separately from the archive and its encryption passphrase, along with the deployment configuration, host bindings, HTTPS edge and DNS configuration, and any CDN routing parameters.

Run the backup with Bash on a machine that can reach PostgreSQL, setting `SOURCE_HOST`, `SOURCE_PORT`, `SOURCE_ROLE`, `SOURCE_DATABASE`, and `BACKUP_FILE` (a new archive path). Keep the OpenPGP passphrase in your offline recovery materials. For password authentication, `export PGPASSFILE` pointing at a private file owned by the operator (`0600`) with matching `host:port:database:user:password` entries:

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

To restore:

1. Record the time between the backup and the incident. Keep public ingress closed and all Signstead processes for the restore database stopped. Use a separate PostgreSQL instance and a new database, and run the matching Signstead build from a directory with the isolated configuration.
2. In a controlled subshell targeting the **new** isolated database, set `PGHOST` (a single TCP host or an absolute socket directory), `PGPORT` (1–65535), `PGUSER` (the application role), `PGDATABASE` (a literal database name), `RESTORE_ADMIN_ROLE` (a maintenance role allowed to create the database for `PGUSER`), and `PGSSLMODE` if applicable. For password authentication, `export PGPASSFILE` pointing to a private file (`0600`) with entries for `RESTORE_ADMIN_ROLE` on `postgres` and `PGUSER` on `PGDATABASE` (do not put passwords in command arguments or logs). Clear unrelated connection variables, run the preflight checks, create the new database, restore the archive, migrate, and revoke restored runtime state:

   ```bash
   set -euo pipefail
   umask 077
   unset DATABASE_URL DATABASE_URL_FILE PGHOSTADDR PGSERVICE PGSERVICEFILE PGPASSWORD PGOPTIONS

   : "${PGHOST:?Set PGHOST}" "${PGPORT:?Set PGPORT}" "${PGUSER:?Set PGUSER}" "${PGDATABASE:?Set PGDATABASE}" "${RESTORE_ADMIN_ROLE:?Set RESTORE_ADMIN_ROLE}"
   [[ $PGHOST != *,* && $PGHOST != *[[:space:]]* ]]
   [[ $PGHOST == /* || $PGHOST =~ ^[[:alnum:].:-]+$ ]]
   [[ $PGPORT =~ ^[0-9]{1,5}$ ]]
   (( 10#$PGPORT >= 1 && 10#$PGPORT <= 65535 ))
   [[ $PGDATABASE =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]
   [[ $PGUSER =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $RESTORE_ADMIN_ROLE =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]
   case ${PGSSLMODE-prefer} in
     disable|allow|prefer|require|verify-ca|verify-full) ;;
     *) exit 1 ;;
   esac
   export PGHOST PGPORT PGUSER PGDATABASE PGSSLMODE PGPASSFILE

   psql -X --dbname=postgres --username="$RESTORE_ADMIN_ROLE" -v ON_ERROR_STOP=1 -c 'SELECT 1'
   gpg --decrypt "$BACKUP_FILE" >/dev/null
   createdb --maintenance-db=postgres --username="$RESTORE_ADMIN_ROLE" --owner="$PGUSER" -- "$PGDATABASE"
   gpg --decrypt "$BACKUP_FILE" |
     pg_restore --exit-on-error --single-transaction --no-owner --no-acl --dbname="$PGDATABASE"
   signstead --pg-env migrate
   signstead --pg-env recovery revoke-runtime
   ```

   An existing target database is an error, and any authentication or import failure must stop with public ingress closed. `--pg-env` skips `.env` and uses the same `PG*` target for `migrate` and `recovery revoke-runtime`. `signstead --pg-env recovery revoke-runtime` acts on the entire selected database: it drops restored Signstead sessions, passkey ceremonies, OIDC requests, codes and access tokens, MCP requests, consents, codes and access/refresh tokens, and pending claim and password recovery proofs; it revokes outstanding member and administrator invitations while keeping their history; and it invalidates pending TXT and HTTPS probes in draft or paused projects, releasing temporary draft holds while preserving paused frozen domains, issuer, and verification method. The command reports whether anything changed and records a secret-free instance audit event when it makes a change (including domain-only changes). If it fails or the result is uncertain, retry while all Signstead processes are still stopped; a successful retry against the cleared database reports `"changed":false`.

3. Mount the matching KEK read-only through `SIGNSTEAD_KEK_DIR` or the original version-1 `SIGNSTEAD_KEK_FILE` (see [Rewrap encrypted storage with a new KEK version](#rewrap-encrypted-storage-with-a-new-kek-version)), supply the isolated domain and key settings, and start Signstead in the **same target `PG*` environment** on unused loopback ports:

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 signstead --pg-env serve
   ```

   From another terminal, run `curl --fail http://127.0.0.1:18082/readyz` (for Compose deployments, see [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy)). Verify the retained issuers and JWKS, and use a private HTTPS route with the original exact hostnames to check console and member sign-in, OIDC, and MCP. Use `recovery reset-console EMAIL` for an existing instance administrator if necessary.

4. Reconcile changes made after the backup: administrator roles, project membership and permissions, disabled accounts, password and passkey changes, and any long-lived client, resource, or signing keys that were rotated or revoked. Lock or reset anything you cannot verify. Verify current control of each login domain, recent domain bindings and permanent retirement decisions, DNS, TLS, HTTPS routes, and CDN mappings, replace stale pending DNS ownership challenges, and reissue needed invitations and recovery links after verifying recipients.
5. Coordinate with each relying party before reopening public ingress. Website sessions and business API keys are independent of Signstead, and already delivered ID tokens may still verify until expiry. Users must make a new MCP connection and grant consent again.

## Audit events and retention

Instance administrators can open **Instance events** for instance-scoped events, and project or delegated administrators can use **Audit** in a project for that project's events. Filter by action prefix, outcome, inclusive UTC dates, or correlation ID. The JSON export includes up to 10,000 matching events and omits actors and targets; narrow the filters for larger exports.

New events record the outcome of the logged operation and a random correlation ID shared by writes in the same database transaction. A denied outcome is recorded when the application logs that decision, such as denied MCP consent. The correlation ID links recorded events from one transaction and does not track a user across separate requests. Older events keep unknown outcomes and correlation IDs. Views expose structured target identifiers and withhold free-form historical targets.

Audit retention is indefinite by default. Before deleting old events, verify a protected backup and export required history in bounded date ranges. During a maintenance window, connect as the PostgreSQL operator to the intended database, preview with a fixed UTC `cutoff`, record the affected count, and delete inside a transaction using the same database and `cutoff`. If the count matches expectations, explicitly run `COMMIT;`; otherwise run `ROLLBACK;`:

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z <<'SQL'
SELECT project_ref, count(*)
FROM audit_events WHERE created_at < :'cutoff'::timestamptz GROUP BY project_ref;
SQL
```

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z
```

```sql
BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```
