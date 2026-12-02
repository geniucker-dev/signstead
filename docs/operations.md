# Operations

[Home](../README.md) · English · [简体中文](operations.zh-CN.md)

## Upgrade to unified Applications

Push a `v*` version tag, for example `git tag v0.1.0 && git push origin v0.1.0`. CI runs verification, publishes the `linux/amd64` and `linux/arm64` images to Docker Hub, then queues the release. The release job refreshes Git tags before assigning floating image tags and creates a GitHub Release with notes generated from the commit history. Use `vMAJOR.MINOR.PATCH` with an optional SemVer prerelease suffix and omit `+build` metadata for Docker tag compatibility. The highest stable version updates `geniucker/signstead:latest` and becomes GitHub’s Latest Release. Rerun an older tag from GitHub Actions to publish its versioned image and update or create its GitHub Release. The run preserves `:latest` and any floating version tags already reserved for higher versions. Each push to `main` updates `geniucker/signstead:edge`.

For production, use the default `latest` tag or pin a version in `.env`, for example `SIGNSTEAD_IMAGE=geniucker/signstead:0.1.0`. To use development builds, including before the first stable release, set `SIGNSTEAD_IMAGE=geniucker/signstead:edge` in `.env`.

To upgrade Signstead, update `SIGNSTEAD_IMAGE` in `.env` if you pin a version or digest, then run `docker compose pull signstead && docker compose up -d signstead`. Deployments still using a Compose file that builds from source need the updated `compose.yaml` before pulling.

For deployments at migration 0023, migration 0024 creates the parent application records, copies redirect URI strings verbatim, and verifies the backfill in one transaction. Existing website clients retain their IDs, credentials, and assignments. Existing MCP resources and clients retain their IDs, credentials, permissions, and connections.

Migration 0025 upgrades a database at 0023 or 0024 and preserves project members, issuer, signing keys, applications, grants, and the running OIDC and MCP state. Existing members keep the member role. Retained historical audit events record the actor type and email where available. Delegated console accounts are removed, unredeemed legacy project invitations are revoked, and outstanding old member recovery links are removed. After upgrading, the instance console highlights each active project that needs its first native administrator invitation. Accept the new invitation and use `https://id.example1.com/admin` for project management.

## Reset a console administrator

If instance administrators lose access, run the following command in an interactive terminal, replacing `admin@example.org` with the existing instance administrator's email:

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

Open the private 30-minute link to reset the named administrator's password. In normal mode, issuing the link revokes previous console sessions and pending invitations while keeping existing passkeys. If an authenticator is lost or suspected compromised, append `--revoke-passkeys` to immediately revoke existing passkeys, console sessions, pending invitations, and pending project administrator invitations and emergency recovery links issued by that administrator, then finish the password reset before enrolling a new authenticator.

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

Choose your deployment path before running any command:

- **Compose installation still using single-file v1**: go to [First v1-to-v2 switch in Compose](#first-v1-to-v2-switch-in-compose).
- **Compose installation already using a version directory (including v2-only via explicit `-f`)**: go to [Deployments already switched via explicit `-f` (including v2-only)](#deployments-already-switched-via-explicit--f-including-v2-only).
- **Direct (non-Compose) deployment**: follow the generic `signstead key` CLI steps below.

The original `SIGNSTEAD_KEK_FILE` is version 1. For rotation, mount a read-only key directory and set `SIGNSTEAD_KEK_DIR`. Each `VERSION.key` file contains exactly 32 random bytes. Keep each version bound to its original bytes and retain the source copy in offline backup.

Use a maintenance window. Stop pre-0016 servers before the upgrade and keep them stopped during rewrap. Install both versions for the operator CLI, read the current revision from `kek-status`, and run `rewrap` against the same database (for example, moving from version 1 to version 2 at revision 0):

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

Rewrap updates encrypted signing keys, pending DNS challenges, passkey padding, and the active policy in one transaction. On a failed or uncertain attempt, retry with the same source, destination, and revision. After success, the same command verifies the destination without rewriting it while that transition is current. If the revision has moved again, the old command fails; read the new revision and review the current version before deciding on a new operation. For example, after the switch above succeeds, a deliberate rollback with both original files uses `signstead key rewrap 2 1 1`, and a later move from 1 to 2 uses revision 2. Never substitute different bytes under a registered version number.

Restart with the destination key available, check readiness, sign in to a relying party, and confirm any pending TXT handoff. Remove the source from the online mount after verification, back up the database, and retain the matching active KEK version offline. On the first start or rewrap after 0016, an initialized 0014 installation keeps its existing derived passkey padding, while a fresh installation or a direct upgrade from 0013 or earlier generates independent padding once. Existing passkey credentials remain valid across this one-time change, and subsequent rewraps preserve the padding.

### First v1-to-v2 switch in Compose

If your Compose deployment already uses a version directory (including v2-only), skip this section and go to [Deployments already switched via explicit `-f` (including v2-only)](#deployments-already-switched-via-explicit--f-including-v2-only).

Both Compose branches below require Docker Compose (with `!reset`/`!override` and JSON config support), Bash, OpenSSL, Python 3 (with `os.link` and `os.unlink`), GNU-compatible `stat -c`, `mkdir`, `chmod`, `cat`, `wc`, `tr`, and `cmp` on the host. Keep the outer `secrets` directory private (a real directory with no group or other permission bits), and run key preparation and offline backup with a host identity authorized to read those files (do not widen valid owner/group access to make a check pass). If an interrupted run leaves any of `secrets/database_url.new`, `secrets/signing_kek.new`, `secrets/kek/1.key.new`, or `secrets/kek/2.key.new`, the helper stops without changing files; when no preparation process is running, remove a pending path only if it is confirmed to be a hard link to the regular published file (keep any unconfirmed file for inspection) and retry.

Run from the deployment directory while the intact original `secrets/signing_kek` is still available:

```sh
bash scripts/prepare-secrets.sh prepare-kek-directory
```

Save offline copies of both KEKs. On the stock service with default file selection, generate a persistent `compose.override.yaml` through the helper (which refuses an existing override, custom Compose selection, or customized service secret list):

```sh
bash scripts/prepare-secrets.sh write-kek-override
```

For a customized deployment, merge the changes into your normal effective Compose files: remove `SIGNSTEAD_KEK_FILE` (or use `!reset null` in an override) and the legacy `signing_kek` secret mount, add `SIGNSTEAD_KEK_DIR=/run/signstead-kek`, and bind `./secrets/kek` there read-only. If using `secrets: !override`, retain **all** non-KEK secrets including their `source`, `target`, and other options. Keep the existing project identity, database volume, environment, network, and `.env` settings, and persist the full Compose selection before continuing.

Pull the configured Signstead image with `docker compose pull signstead` so `signstead key check-files` is available. Then, from an ordinary shell using the persistent project settings, run `check-kek-directory 1 2` **before** stopping anything; if it fails, keep the running old service up:

```sh
bash scripts/prepare-secrets.sh check-kek-directory 1 2
```

After `check-kek-directory 1 2` succeeds, stop this Compose project's `signstead` service:

```sh
docker compose stop signstead
```

Stop any other old Signstead instances using the same database one by one and confirm all are stopped before continuing, then query `key kek-status` (which runs migrations before querying policy):

```sh
docker compose run --rm --no-deps --pull never -T signstead key kek-status
```

If `key kek-status` reports version 1 and revision 0, run the rewrap and recreate Signstead (if the result was uncertain, check policy first; if the expected destination and next revision are already present, continue to recreation without another rewrap):

```sh
(
  set -e
  docker compose run --rm --no-deps --pull never -T signstead key rewrap 1 2 0
  docker compose up -d --no-deps --force-recreate signstead
)
```

From a new ordinary shell, run [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy) and verify a fresh website sign-in and any pending TXT handoff **before** retiring online version 1. Confirm both offline originals, the current active version, and that this transition matches, then run `check-kek-directory 1 2` again before removing the two explicit online v1 paths (`secrets/kek/1.key` and `secrets/signing_kek`), check version 2, recreate with ordinary commands, and repeat the readiness and sign-in checks:

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  rm -f -- secrets/kek/1.key secrets/signing_kek
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

Keep version 1 offline with older backups.

### Deployments already switched via explicit `-f` (including v2-only)

Do not run `prepare-kek-directory`, generate a new key, restore version 1, or rewrap. Using your known-working original `-f` and `-p` selection, record the active version (and `revision` if the compatible service reports it; otherwise record the active version, project/volume identity, and readiness, and read the first `revision` after upgrading—do not invoke a newer binary on a live database of uncertain schema).

Meet the host tool and private `secrets` directory prerequisites from [First v1-to-v2 switch in Compose](#first-v1-to-v2-switch-in-compose). Persist the exact existing Compose file list, order, and separator (for example `COMPOSE_FILE=compose.yaml:compose.kek-dir.yaml`)—and `COMPOSE_PROJECT_NAME` if a project name was previously selected with `-p`—by editing `.env` in place without replacing other settings. Retain the original project name, existing custom secret targets, and the database volume.

From a fresh ordinary shell using that persistent selection, confirm that the active project and database volume match what you recorded earlier, then pull the configured Signstead image with `docker compose pull signstead` so `signstead key check-files` is available. Run the no-database preflight `check-kek-directory 2` using the active version (a failure leaves the existing service running), then stop this Compose project's `signstead` service; do not continue if either step fails:

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose stop signstead
)
```

Stop any other old Signstead instances using the same database one by one and confirm all are stopped before continuing, then recreate the service:

```sh
docker compose up -d --no-deps --force-recreate signstead
```

Verify internal readiness, that the active key version is unchanged (compare `revision` against the recorded value if the earlier service reported one; otherwise record the first `revision` after migration), the original project, database volume, and issuer, and a fresh sign-in. Offline version 1 stays offline.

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
2. On a host with Bash, the matching `signstead` executable (on `PATH` or exported as an absolute path in `SIGNSTEAD_BIN`), PostgreSQL client tools (`psql`, `createdb`, `pg_restore`), GPG, `mktemp`, and `rm` (the runtime container does not include these tools), run from the matching release/source root (or pass the absolute path to `scripts/restore-database.sh` from an isolated directory) targeting a **new** database on an isolated PostgreSQL instance. The maintenance role (`RESTORE_ADMIN_ROLE`) must be able to connect to `postgres`, create a database owned by `PGUSER`, and (on PostgreSQL 16+) `SET ROLE` to `PGUSER`.

   Export the target connection variables, private `TMPDIR`, and optional `SIGNSTEAD_BIN` so child processes receive them, and set `BACKUP_FILE` and `RESTORE_ADMIN_ROLE` in the calling shell:

   - **TCP**: `export PGHOST PGPORT PGDATABASE PGUSER PGSSLMODE=verify-full PGSSLROOTCERT PGPASSFILE TMPDIR` (and `SIGNSTEAD_BIN` if needed). `PGSSLROOTCERT` must be a readable PEM CA file, `PGHOST` the certified hostname or IP, and `PGPASSFILE` a dedicated private regular file (`0600`, LF lines, escaping literal `:` or `\` with `\`) containing exact entries for `RESTORE_ADMIN_ROLE` on `postgres` and `PGUSER` on `PGDATABASE` (avoid wildcard entries). For this TCP restore, the libpq tools, `signstead --pg-env` commands, and subsequent `serve` connections all trust only the CA certificates in `PGSSLROOTCERT` and verify `PGHOST`.
   - **Unix socket**: `export PGHOST PGPORT PGDATABASE PGUSER TMPDIR` with `PGHOST` set to an absolute socket directory, `export PGSSLMODE=disable` (or `unset PGSSLMODE`), and `unset PGPASSFILE PGSSLROOTCERT` using local peer or trust authentication.

   `TMPDIR` must be on a private, protected filesystem with enough space for one decrypted archive. The helper decrypts the archive once into a private scratch directory, verifies that `pg_restore` can read its listing before creating the database, and removes the plaintext on normal exit or handled signals (a hard kill or host crash can leave that private scratch directory behind).

   Unset `DATABASE_URL` and `DATABASE_URL_FILE` (in `--pg-env` mode Signstead skips `.env` and rejects unsupported libpq overrides such as `PGHOSTADDR`, `PGSERVICE`, `PGPASSWORD`, and `PGCHANNELBINDING`), then run the restore, migration, and runtime revocation in the same target environment:

   ```bash
   unset DATABASE_URL DATABASE_URL_FILE
   (
     set -e
     bash scripts/restore-database.sh "$BACKUP_FILE" "$RESTORE_ADMIN_ROLE"
     "${SIGNSTEAD_BIN:-signstead}" --pg-env migrate
     "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery revoke-runtime
   )
   ```

   An existing target database stops creation. `scripts/restore-database.sh` creates the new database; if `pg_restore` fails inside its single transaction, the archive import rolls back while the newly created database remains (if a connection drop leaves commit status uncertain, keep public ingress closed and verify). Use a new target database if starting over. `signstead --pg-env recovery revoke-runtime` acts on the entire selected database: it drops restored Signstead sessions, passkey ceremonies, OIDC requests, codes, access tokens and saved website consents, MCP requests, consents, codes and access/refresh tokens, and pending claim and password recovery proofs; it revokes outstanding member and administrator invitations while keeping their history; and it invalidates pending TXT and HTTPS probes only for draft or paused projects that actually have pending verification, releasing temporary draft holds while preserving active bindings and paused frozen domains, issuers, and verification methods (for projects with pending verification, restart any needed domain proof from a new TXT/probe step, even if the proof in the backup was unexpired). The command reports whether anything changed and records a secret-free instance audit event when it makes a change (including domain-only changes). If it fails or the result is uncertain, retry while all Signstead processes are still stopped; a successful retry against the cleared database reports `"changed":false`.

   Only after the entire restore, migration, and revocation block succeeds, run the optional administrator password reset interactively in the same target `--pg-env` environment with `SIGNSTEAD_ADMIN_HOST` exported and `ADMIN_EMAIL` set (use the 30-minute link via the isolated HTTPS route without capturing output):

   ```sh
   "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery reset-console "$ADMIN_EMAIL"
   ```

3. Export the matching KEK path (`SIGNSTEAD_KEK_DIR` or version-1 `SIGNSTEAD_KEK_FILE`, see [Rewrap encrypted storage with a new KEK version](#rewrap-encrypted-storage-with-a-new-kek-version)), `SIGNSTEAD_ADMIN_HOST`, and any configured `SIGNSTEAD_PROJECT_HOSTS` or `SIGNSTEAD_DOMAIN_DNS` (plus `SIGNSTEAD_UI_DIR` if the built UI is outside `frontend/dist`), and start Signstead in the **same target `--pg-env` environment** on unused loopback ports:

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 "${SIGNSTEAD_BIN:-signstead}" --pg-env serve
   ```

   From another terminal, run `curl --fail http://127.0.0.1:18082/readyz` (for Compose deployments, see [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy)). Verify the retained issuers and JWKS, and use a private HTTPS route with the original exact hostnames to check console and member sign-in, OIDC, and MCP.

4. Reconcile changes made after the backup: administrator roles, project membership and permissions, disabled accounts, password and passkey changes, and any long-lived client, resource, or signing keys that were rotated or revoked. Lock or reset anything you cannot verify. Verify current control of each login domain, recent domain bindings and permanent retirement decisions, DNS, TLS, HTTPS routes, and CDN mappings. Active projects keep their existing domain binding without re-claiming; for paused self-managed projects, verify routing and TLS manually before resuming directly; for paused or pending independent-owner projects, restart the required TXT and HTTPS probe verification. Reissue needed invitations and recovery links after verifying recipients.
5. Coordinate with each relying party before reopening public ingress. Website sessions and business API keys are independent of Signstead, and already delivered ID tokens may still verify until expiry. Users must make a new MCP connection and grant consent again.

## Audit events and retention

Instance administrators can open **Instance events** for instance-scoped events and view retained project events from **Audit log** in the instance console. Project administrators can view their project’s audit log at `/admin`. Filter by action prefix, outcome, inclusive UTC dates, or correlation ID. JSON export includes up to 10,000 events with the captured actor and actor type. Offline policy events include the public `client_id/resource_id` pair. Narrow the filters for larger exports.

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
