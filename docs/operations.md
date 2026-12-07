# Operations

[Home](../README.md) · English · [简体中文](operations.zh-CN.md)

## Versions and upgrades

| Image reference | Use |
| --- | --- |
| `geniucker/signstead:latest` | Compose default for production. Follows the latest stable release. |
| `geniucker/signstead:0.1.0` | Pin a specific release. |
| `geniucker/signstead:0.1` | Follow patches in a minor release series. |
| `geniucker/signstead@sha256:<digest>` | Pin the exact image by its manifest digest. |
| `geniucker/signstead:edge` | Follows development builds from `main`. |

Take an [encrypted backup](#backup-and-isolated-recovery) before upgrading. If you pin a tag or digest, update `SIGNSTEAD_IMAGE` in `.env`. If you still use a Compose file that builds from source, switch to the image-based `compose.yaml` before pulling. Keep the existing database volume and Compose selection.

```sh
docker compose pull signstead && docker compose up -d signstead
```

Signstead applies pending database migrations at startup. [Check readiness](quickstart.md#2-configure-caddy-and-check-health) and test a fresh website sign-in.

For maintainers, pushing `vMAJOR.MINOR.PATCH` or a tag with a SemVer prerelease suffix publishes `linux/amd64` and `linux/arm64` images. Use tags without `+build` metadata. A serialized release job promotes eligible floating tags and generates GitHub Release Notes from the commit history. Rerun an older tag to republish its versioned image and release. Newer versions retain `:latest` and any other floating tags they supersede.

## Reset a console administrator

Run this command in an interactive terminal with the email of an existing instance administrator.

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

Open the private, single-use link within 30 minutes. Issuing it ends existing console sessions and cancels pending console invitations. If an authenticator was lost or compromised, append `--revoke-passkeys` to revoke existing passkeys and pending project administrator invitations and emergency recovery links issued by that administrator. Enroll a new passkey after the reset.

For project accounts, see [Member account recovery](administration.md#member-account-recovery).

## Rotate a project signing key

Use the operator CLI with the service’s database and read-only KEK configuration. In Compose, prefix these commands with `docker compose exec signstead`. Substitute the project UUID and a fresh UUID for the new key ID. Reuse that key ID when retrying.

1. Check the current state and publish the new public key.

   ```sh
   signstead key status PROJECT_UUID
   signstead key rotate PROJECT_UUID publish NEW_KID
   ```

2. Check that the project’s JWKS contains both keys. Wait 60 seconds for the JWKS cache window, then activate the new key. Resuming a paused project restarts the window for a pending key.

   ```sh
   signstead key rotate PROJECT_UUID activate NEW_KID
   ```

3. Retire the old key after the retention deadline reported by `key status`. The deadline covers the expiry of the last old ID token or signed JWT resource access token plus 60 seconds of clock skew. JWT personal access tokens use independent per-token single-use keys and are not affected by project signing key rotation.

   ```sh
   signstead key rotate PROJECT_UUID retire OLD_KID
   ```

## Rewrap storage with a new KEK version

The original `SIGNSTEAD_KEK_FILE` is version 1. For rotation, use a read-only `SIGNSTEAD_KEK_DIR` with exactly 32 random bytes in each `VERSION.key` file. Keep each version bound to its original bytes and back up both keys offline.

### First Compose switch from v1 to v2

Use Docker Compose with `!reset`, `!override` and JSON config support, plus Bash, OpenSSL, and Python 3. Keep `secrets/` at mode `0700` and run the helpers as a host user authorized to read the files.

> [!NOTE]
> If an interrupted run leaves a `.new` file, remove it and retry only after the helper has stopped and you confirm the file is a hard link to the published file.

**Prepare and preflight.** While the original `secrets/signing_kek` is still available, prepare the version directory and save both keys offline.

```sh
bash scripts/prepare-secrets.sh prepare-kek-directory
```

For standard Compose file selection and service mounts, generate a persistent `compose.override.yaml`.

```sh
bash scripts/prepare-secrets.sh write-kek-override
```

For an existing override or custom service, remove `SIGNSTEAD_KEK_FILE` and the old `signing_kek` mount from your effective configuration. Set `SIGNSTEAD_KEK_DIR=/run/signstead-kek` and bind `./secrets/kek` there read-only. If you use `secrets: !override`, preserve every other secret and its options. Persist the file selection and keep the project name, database volume, network, and existing environment settings.

Run `docker compose pull signstead` first. From a fresh shell using the persistent configuration, check that the container can read both keys. Keep the old service up if preflight fails.

```sh
bash scripts/prepare-secrets.sh check-kek-directory 1 2
```

**Stop and rewrap.** In the maintenance window, stop this service. Proceed only if the stop succeeds.

```sh
docker compose stop signstead
```

Stop any other Signstead processes connected to the database. Once all have stopped, query the KEK policy. This command applies pending migrations first.

```sh
docker compose run --rm --no-deps --pull never -T signstead key kek-status
```

If the policy reports version 1 and revision 0, rewrap and recreate the service. If the previous attempt had an uncertain result, read the policy first. Version 2 at revision 1 means you can proceed to recreation.

```sh
(
  set -e
  docker compose run --rm --no-deps --pull never -T signstead key rewrap 1 2 0
  docker compose up -d --no-deps --force-recreate signstead
)
```

**Verify and remove online v1.** From a fresh shell, [check readiness](quickstart.md#2-configure-caddy-and-check-health), test a fresh sign-in, check any pending TXT handoff, and reveal an existing stored client or resource secret in `/admin`. Verify both offline originals and active version 2 before removing the two online v1 paths.

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  rm -f -- secrets/kek/1.key secrets/signing_kek
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

Repeat readiness and sign-in checks. Back up the database and keep version 1 offline with older archives.

### Compose deployments already using a version directory

1. Use the original `-f` and `-p` selection to record the project name, database volume, readiness, active KEK version, and revision if available. Use the CLI matching the running service on the live database. If it cannot report a revision, record it after upgrading.
2. In the existing `.env`, persist the exact file order and separator, such as `COMPOSE_FILE=compose.yaml:compose.kek-dir.yaml`. Set `COMPOSE_PROJECT_NAME` if you used `-p`. Preserve custom secret targets and the database volume.
3. From a fresh shell, confirm the project and volume. Run `docker compose pull signstead` and preflight the active version without touching the database, for example `bash scripts/prepare-secrets.sh check-kek-directory 2`.
4. After preflight passes, run `docker compose stop signstead` and stop any other Signstead processes sharing the database. Then run `docker compose up -d --no-deps --force-recreate signstead`.
5. Check readiness, active version, recorded revision if available, project, volume, and issuer. Test a fresh sign-in. Use the existing key directory as-is, including a directory that contains only v2.

### CLI parameters and retries

With all servers stopped and both key versions installed for the operator CLI, use `signstead key kek-status` to read the active version and revision. The arguments to `key rewrap` are source version, destination version, and current revision, for example `signstead key rewrap 1 2 0`. This atomically re-encrypts signing keys, pending DNS TXT challenges, passkey padding, and stored current secrets for manually registered confidential OAuth clients and opaque API resources, and updates the active policy in one transaction. Legacy digest-only credentials created before encrypted storage and dynamically registered connector secrets have no stored secret envelope, so they report `0` in the envelope counts until a manual secret is rotated.

Retry a failed or uncertain request with the same arguments. If the same transition already committed, the CLI verifies the result. If the revision moved again, check current policy before starting another transition. Restart with the destination key available and verify readiness, sign-in, any pending TXT handoff, and revealing an existing stored client or resource secret in `/admin` before removing the source key from the online mount.

## Backup and isolated recovery

### Daily encrypted backup

Pause writes while taking the PostgreSQL archive. Record the backup time, Signstead version, and active KEK version from `signstead key kek-status`. Store the encrypted archive, GPG passphrase, matching original KEK bytes, and deployment configuration separately offline. Keep the Compose, Caddy, DNS, and CDN settings you need to rebuild the deployment.

On a host that can reach PostgreSQL, set `SOURCE_HOST`, `SOURCE_PORT`, `SOURCE_ROLE`, `SOURCE_DATABASE`, and a new `BACKUP_FILE`. For password authentication, export `PGPASSFILE` pointing to an operator-owned file with mode `0600` and an exact matching entry.

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

### Restore and revoke runtime credentials

1. Record the gap between backup and incident. Close public ingress and stop every Signstead process pointing at the restore target. Choose a new database name on a separate PostgreSQL instance.
2. Work from the matching source or release directory with Bash, GPG, PostgreSQL client tools, and the matching `signstead` binary. If needed, export its absolute path as `SIGNSTEAD_BIN`. Set `BACKUP_FILE` and `RESTORE_ADMIN_ROLE`. The maintenance role must connect to `postgres`, create a database owned by `PGUSER` and, on PostgreSQL 16 or later, `SET ROLE` to `PGUSER`.

   Export `PGHOST PGPORT PGDATABASE PGUSER TMPDIR`. Use a private, protected `TMPDIR` with space for one decrypted archive. The helper removes the decrypted copy on exit. Check this directory for leftover plaintext after a host crash or forced kill.

   - **TCP.** Export `PGSSLMODE=verify-full`, `PGSSLROOTCERT`, and `PGPASSFILE`. Use a certified hostname or IP for `PGHOST` and a readable PEM CA file. Use a dedicated regular password file with mode `0600` and LF line endings. Add exact entries for `RESTORE_ADMIN_ROLE` on `postgres` and `PGUSER` on `PGDATABASE`. Escape literal colons and backslashes with a backslash. Both the PostgreSQL tools and Signstead validate the server name against the supplied CA for the restore and subsequent connections.
   - **Unix socket.** Set `PGHOST` to the absolute socket directory. Set `PGSSLMODE=disable` or unset it, unset `PGPASSFILE` and `PGSSLROOTCERT`, and use local peer or trust authentication.

3. Run this block in the same shell. `--pg-env` uses the exported environment and skips `.env`. Clear additional connection overrides such as `PGHOSTADDR`, `PGSERVICE`, `PGPASSWORD`, and `PGCHANNELBINDING` first.

   ```bash
   unset DATABASE_URL DATABASE_URL_FILE
   (
     set -e
     bash scripts/restore-database.sh "$BACKUP_FILE" "$RESTORE_ADMIN_ROLE"
     "${SIGNSTEAD_BIN:-signstead}" --pg-env migrate
     "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery revoke-runtime
   )
   ```

   The helper checks that the archive is readable before creating the database. If the import fails, its transaction rolls back and the new database remains. Keep ingress closed and check the result if commit status is uncertain. Use a new database name to start over.

   `recovery revoke-runtime` clears database-wide sessions, passkey ceremonies, OIDC and MCP requests, consents, codes and tokens, and outstanding claim and recovery proofs. It also revokes all active personal access tokens (invalidating opaque personal tokens and removing JWT personal token public keys from `/oauth/jwks`) and deletes unapproved dynamically registered clients. It revokes pending invitations while preserving their history. The command invalidates pending TXT and HTTPS proofs on draft or paused projects, and temporary draft reservations are released. Active bindings and frozen paused domains, issuers, and verification methods are preserved.

   Retry the revocation alone if it fails or its result is uncertain. Keep all Signstead processes stopped. Changes produce an instance audit event. A repeat on the cleared database reports `"changed":false`.

4. If you need to restore console access, export `SIGNSTEAD_ADMIN_HOST`, set `ADMIN_EMAIL`, and run this command interactively after the block succeeds. Use the link within 30 minutes on the isolated HTTPS route.

   ```sh
   "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery reset-console "$ADMIN_EMAIL"
   ```

### Verify and reopen ingress

1. Keep the same target `--pg-env` environment. Export the matching `SIGNSTEAD_KEK_DIR` or version-1 `SIGNSTEAD_KEK_FILE` and `SIGNSTEAD_ADMIN_HOST`. Export any configured `SIGNSTEAD_PROJECT_HOSTS`, `SIGNSTEAD_DOMAIN_DNS`, or `SIGNSTEAD_UI_DIR`. Start on unused loopback ports.

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 "${SIGNSTEAD_BIN:-signstead}" --pg-env serve
   ```

2. From another terminal, run `curl --fail http://127.0.0.1:18082/readyz`. Use private HTTPS routes with the original hostnames to check issuers, JWKS, console and member sign-in, OIDC, and MCP.
3. Reconcile post-backup changes to roles, memberships, permissions, disabled accounts, passwords, passkeys, and long-lived credentials. Lock or reset anything you cannot verify. Check current domain control, later binding or retirement decisions, DNS, certificates, and proxy routes.
4. Restart TXT and HTTPS verification where needed. Verify recipients before reissuing invitations or recovery links. Coordinate website sessions and business API keys with each relying party before reopening public ingress. Members need to authorize their MCP connections again and recreate any needed personal access tokens (revoked JWT personal token keys are removed from JWKS immediately, subject to resource JWKS caching). Previously issued signed OIDC ID tokens and OAuth JWT resource access tokens can still pass cryptographic verification at relying parties and resources until their `exp`, up to five minutes after issuance.

## Audit events and retention

Instance administrators can view **Instance events** and open project audit logs from the console. Project administrators can view their own project log at `/admin`.

Filter by action prefix, outcome, UTC date range, or `correlation_id`. JSON export includes up to 10,000 events. Narrow the date range for a larger export. Events written in the same database transaction share a `correlation_id`.

Audit retention is indefinite by default. Verify a protected backup and export any history you need before pruning. In a maintenance window, connect to the intended database with a fixed UTC cutoff, for example `psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z`. Preview the count, then delete in a transaction.

```sql
SELECT count(*) FROM audit_events WHERE created_at < :'cutoff'::timestamptz;

BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```

Run `COMMIT;` if the deleted row count matches your expectation. Otherwise run `ROLLBACK;`.
