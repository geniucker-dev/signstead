# Signstead

English · [简体中文](README.zh-CN.md)

Signstead provides project-scoped website sign-in. This increment supports console claiming, operator-reserved and DNS-verified HTTPS project domains, member invitations, and explicitly assigned first-party OIDC websites.

## Install

Set `SIGNSTEAD_ADMIN_HOST` in `.env` to the exact console host. To reserve project hosts that you control, list them in `SIGNSTEAD_PROJECT_HOSTS`. You can leave this list empty and verify custom project hosts by DNS. Install Docker Compose and generate deployment secrets once from the checkout.

```sh
umask 077
mkdir -m 0700 secrets
openssl rand -hex 32 | tr -d '\n' > secrets/postgres_password
{
  printf 'postgres://signstead:'
  cat secrets/postgres_password
  printf '@postgres/signstead'
} > secrets/database_url
openssl rand -out secrets/signing_kek 32
chmod 0444 secrets/database_url secrets/signing_kek
docker compose up -d --build
```

Keep the secrets directory private. Compose mounts the database URL and the raw signing KEK read-only for the non-root application process. Preserve the original KEK alongside the deployment's recovery materials.

Signstead applies pending database migrations before opening its listeners. After an install or upgrade, check liveness and readiness inside the Signstead container. The operations listener uses container loopback on port 8082. The host publishes only the console and project ports.

```sh
docker compose exec -T signstead bash -se <<'SH'
for path in healthz readyz; do
  exec 3<>/dev/tcp/127.0.0.1/8082
  printf 'GET /%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' "$path" >&3
  IFS= read -r status <&3
  status=${status%$'\r'}
  printf '%s %s\n' "$path" "$status"
  test "$status" = 'HTTP/1.1 204 No Content'
  exec 3>&-
done
SH
```

Configure the [HTTPS edge](https://caddyserver.com/docs/caddyfile/options#strict_sni_host) for each exact public name and keep both application ports on loopback. Avoid logging sensitive request query strings. Replace the placeholder hostnames in these Caddy sites with names you control.

```caddyfile
{
    servers {
        strict_sni_host on
    }
}

admin.example.org {
    reverse_proxy 127.0.0.1:8080 {
        header_up -Forwarded
        header_up -X-Forwarded-Host
        header_up -X-Forwarded-Proto
        header_up Host admin.example.org
    }
}
id.example1.com {
    reverse_proxy 127.0.0.1:8081 {
        header_up -Forwarded
        header_up -X-Forwarded-Host
        header_up -X-Forwarded-Proto
        header_up Host id.example1.com
    }
}
```

Each project uses the exact login hostname you choose. For example, enter `id.example1.com` for one project and `id.example2.com` for another. The first project’s issuer is `https://id.example1.com`. The label `id` is only an example.

Run `docker compose exec signstead signstead bootstrap-token` in a terminal. Open the one-time URL and set the console password. If you reserved a host, select it when creating the project. Open its probe through the public HTTPS route and copy the expected response after verifying the certificate and the exact host in the address bar. Submit it in the console to activate the issuer.

For a custom login host, create a draft with the full DNS name or delegate the draft to a project administrator who can propose it. An instance administrator reserves the proposed name for 24 hours. Configure `SIGNSTEAD_DOMAIN_DNS` with the IP address and TCP port of a trusted recursive resolver reachable from Signstead (IPv6 uses brackets). An instance or delegated project administrator can copy the record name, type and value from the project overview while verification is pending. For `id.example1.com`, the TXT record name is `_signstead.id.example1.com`. Relay the record details to the person who manages the external DNS zone. The instance administrator can replace the challenge to invalidate the old value. An older challenge that has no displayed value can also be replaced here. Use a resolver that sees the public view of the zone. Point the exact login host at the instance ingress using the A, AAAA or CNAME record agreed with the instance administrator. After TXT verification, configure the exact HTTPS site and confirm the probe through the public route with normal certificate validation. For a command-line check, use `curl --silent --show-error --fail --proto '=https' --connect-timeout 3 --max-time 5 --max-filesize 256 -w '\n%{http_code}\n' 'https://id.example1.com/.well-known/signstead-domain-verify'`. Confirm HTTP 200 and copy the probe value. Remove the TXT record after activation. The instance administrator can release a draft reservation to change its candidate. A candidate alone does not reserve the name.

Pause a project in its overview to stop sign-in and revoke its Signstead sessions, pending member invitations, codes and access tokens. To resume, start a fresh review and repeat its ownership and HTTPS checks. A previously preconfigured host removed from `SIGNSTEAD_PROJECT_HOSTS` now requires TXT verification. A host previously verified by TXT keeps that requirement. Resume keeps the frozen issuer, members, website grants and signing keys. Existing relying-party sessions are managed by each website. Permanent retirement retains the host reservation.

Invite yourself from Members & invites and accept the link on the project host. Register your website under Applications, record its one-time client secret, and assign the website to your project member. Configure the website for its exact callback, authorization code, S256, `client_secret_basic` and project discovery. Start sign-in at the website's login endpoint.

To return to the console, open the root of your admin host. Members can open the root of their project's login host to see their account and assigned websites.

From **Administrators**, an instance administrator can invite another instance administrator or delegate one or more projects that have not been retired to a console account. Existing console accounts sign in and confirm their password before accepting. If instance administrators lose access, run `docker compose exec signstead signstead recovery reset-console <email>` in an interactive terminal. Open the private 30-minute link to reset the named administrator’s password. The account keeps its identity and the recovery revokes its previous console sessions.

### Passkeys and recovery

Members can open **Account security** from the project portal. Console users can open it from the console navigation. Sign in or confirm your identity before adding, naming or removing your passkeys. A passkey belongs to the exact HTTPS sign-in host. The browser can select a passkey directly or use the email entered at that host. Password sign-in remains available.

**Account security** lists your active Signstead sessions for that console or project, marks the current session, and shows when each session was last active and when it expires. You can sign out one session at a time. Ending a project session also invalidates its website authorization codes and access tokens.

Confirm your identity with your password or a Passkey before changing your password if your sign-in is no longer recent. A password change signs out all sessions for that account and cancels its pending password recovery link. In a project it also clears pending authorization tied to the account and ends MCP connections, including offline access. Your enrolled Passkeys and access assignments remain available. Websites manage their own sessions.

In **Members & invites**, open **Recover account** for the member after verifying their identity. Send the 30-minute recovery link privately. A link expires immediately if its issuer loses access to the project, is disabled, or enters compromise recovery. Migration 0008 discards older pending member links without an issuer. Reissue any affected links after checking the member’s identity. A regular reset signs out existing Signstead sessions and preserves passkeys. Select **Revoke existing passkeys and sessions now** for a lost or compromised authenticator. For the console, append `--revoke-passkeys` to the documented local recovery command for the same immediate revocation. In either case, finish the reset before enrolling a new authenticator.

Signstead uses [webauthn-rs 0.6.2](https://docs.rs/crate/webauthn-rs/0.6.2) under MPL-2.0. Release source for the library and related WebAuthn crates is available from [upstream](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d). The transitive [crypto-glue 0.2.3 source archive](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) is the exact unmodified release pinned in Cargo.lock and is licensed under the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/). The selected RustCrypto backend uses the existing Rust image. Passkey enrollment needs a secure browser context with the standard WebAuthn JSON APIs.

### Private website example

For a private website, register its exact OIDC callback in your project and assign only your own project member account. The local test RP uses a synthetic observation and checks both login and direct access to its protected page and data. The real website controls its own page, data and existing session authorization.

### Rotate a project's signing key

Run the operator CLI with the same database and read-only KEK configuration as Signstead. Use the project UUID and choose a fresh UUID as the new key ID. Keep the same key ID when retrying an operation.

```sh
signstead key status PROJECT_UUID
signstead key rotate PROJECT_UUID publish NEW_KID
signstead key rotate PROJECT_UUID activate NEW_KID
signstead key rotate PROJECT_UUID retire OLD_KID
```

After publishing, check that the project's public JWKS contains both keys. Activation opens after the 60-second JWKS freshness window. Resuming a paused project restarts the window for any pending key. During the overlap existing tokens verify with the old public key. Retire it only after the CLI's reported retention deadline, which covers old ID token expiry and 60 seconds of clock skew. Configure the edge and relying parties to respect the advertised JWKS freshness deadline. The CLI reports key IDs, phases and deadlines.

### Rewrap encrypted storage with a new KEK version

The original `SIGNSTEAD_KEK_FILE` is version 1. For rotation, mount a read-only key directory and set `SIGNSTEAD_KEK_DIR`. Each `VERSION.key` file contains exactly 32 random bytes. The original version 1 file can remain mounted with the legacy variable during the transition. Keep each version bound to its original bytes and retain the source copy in offline backup.

Use a maintenance window. Stop pre-0016 servers before the upgrade and keep them stopped during rewrap. Install both versions for the operator CLI. Read the current revision from `kek-status` and record it with the intended source and destination versions. For a policy at version 1 and revision 0, run the following commands against the same database.

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

Rewrap updates encrypted signing keys, pending DNS challenges, Passkey padding and the active policy in one transaction. On a failed or uncertain attempt, retry with the same source, destination and revision. After success, the same command verifies the destination without rewriting it while that transition is current. If the revision has moved again, the old command fails. Read the new revision and review the current version before deciding on a new operation. For example, after the switch above succeeds, a deliberate rollback with both original files uses `signstead key rewrap 2 1 1`. A later deliberate move from 1 to 2 uses revision 2. Never substitute different bytes under a registered version number.

Restart with the destination key available, check readiness, sign in to a relying party and confirm any pending TXT handoff. Remove the source from the online mount after verification. Back up the database and retain the matching active KEK version offline. On the first start or rewrap after 0016, an initialized 0014 installation keeps its existing derived Passkey padding. A fresh installation or a direct upgrade from 0013 or earlier generates independent padding once. Existing Passkey credentials remain valid across this one-time change. Subsequent rewraps preserve the padding.

#### Switch a Compose installation to a version directory

Run these commands from the deployment directory. Keep the outer `secrets` directory private. The bind-mounted subdirectory must be traversable by UID 65532, and each key must be readable by that user. For a new version 2, populate the subdirectory once.

```sh
mkdir -m 0755 secrets/kek
install -m 0444 secrets/signing_kek secrets/kek/1.key
(umask 077; openssl rand -out secrets/kek/2.key 32)
chmod 0444 secrets/kek/2.key
```

Save the following as `compose.kek-dir.yaml`. Use a Docker Compose version that supports `!reset` and `!override`. The override removes the legacy file setting and mount and binds the version directory read-only.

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

Validate the merged configuration, stop Signstead for the maintenance window, and leave PostgreSQL running. If `kek-status` reports version 1 and revision 0, rewrap and recreate the Signstead service with the new mount.

```bash
set -e
compose=(docker compose -f compose.yaml -f compose.kek-dir.yaml)
"${compose[@]}" config --quiet
"${compose[@]}" stop signstead
"${compose[@]}" run --rm --no-deps signstead key kek-status
"${compose[@]}" run --rm --no-deps signstead key rewrap 1 2 0
"${compose[@]}" up -d --no-deps --force-recreate signstead
```

Run the internal health checks from the install section using `"${compose[@]}" exec -T` in place of `docker compose exec -T`. Verify a fresh website sign-in. Keep version 1 offline for older backups and save version 2 for new backups. After checking both offline copies, stop Signstead and remove both `secrets/kek/1.key` and the original `secrets/signing_kek` from the deployment host. Leave `secrets/kek/2.key` in place, recreate the service with the override, and repeat the health and sign-in checks. Include the override in subsequent Compose starts. A plain container restart keeps the old environment and mounts.

### Restore an instance from backup

Take a daily encrypted PostgreSQL archive and record its timestamp, Signstead version, and active KEK version from `signstead key kek-status`. Make a fresh archive during a write pause so the database and recorded KEK version agree. Save the matching original KEK bytes offline, separately from the archive and its encryption passphrase. Also save the deployment configuration, console and project host bindings, HTTPS edge and DNS configuration, and any CDN routing parameters. Limit access to these records.

Run the following with Bash on a machine that can reach PostgreSQL. Set `SOURCE_HOST`, `SOURCE_PORT`, `SOURCE_ROLE` and `SOURCE_DATABASE` to the source host (or Unix socket directory), port, login role and database name. Set `BACKUP_FILE` to a new archive path. For password authentication, point `PGPASSFILE` at a private file owned by the operator (mode `0600`) with matching `host:port:database:user:password` entries. Set its path in the environment for both backup and restore. Keep the OpenPGP passphrase in your offline recovery materials.

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

1. Record the time between the backup and the incident. Keep public ingress closed and all Signstead processes for the restore database stopped. Use a separate PostgreSQL instance and a new database. Run the matching Signstead build from a directory with the isolated configuration.
2. Set `RESTORE_HOST` and `RESTORE_PORT` to the isolated target cluster, `RESTORE_ADMIN_ROLE` to a role allowed to create the database for `RESTORE_ROLE`, and `RESTORE_DATABASE` to the new database name. For password authentication, the passfile needs an entry for the administrative role on the maintenance database (`postgres`) and one for the application role on the new database. Point `RESTORE_DATABASE_URL_FILE` at the private connection file that Signstead will read. Check that it names the same target host, port, database and application role. Verify the archive before streaming it into the new database.

   ```bash
   set -euo pipefail
   export DATABASE_URL_FILE="$RESTORE_DATABASE_URL_FILE"
   export PGHOST="$RESTORE_HOST" PGPORT="$RESTORE_PORT"
   gpg --decrypt "$BACKUP_FILE" >/dev/null
   createdb --maintenance-db=postgres --username="$RESTORE_ADMIN_ROLE" --owner="$RESTORE_ROLE" -- "$RESTORE_DATABASE"
   gpg --decrypt "$BACKUP_FILE" |
     pg_restore --exit-on-error --single-transaction --no-owner --no-acl \
       --username="$RESTORE_ROLE" --dbname="$RESTORE_DATABASE"
   signstead migrate
   signstead recovery revoke-runtime
   ```

   The recovery command acts on the entire selected database. It drops restored Signstead sessions, Passkey ceremonies, OIDC requests, codes and access tokens, MCP requests, consents, codes and access/refresh tokens, and pending claim and password recovery proofs. It revokes outstanding member and administrator invitations and keeps their history. The command reports whether anything changed and records a secret-free instance audit event when it makes a change. If it fails or the result is uncertain, retry while all Signstead processes are still stopped. A successful retry against the same cleared database reports `"changed":false`.
3. Mount the matching KEK read-only through `SIGNSTEAD_KEK_DIR` or the original version-1 `SIGNSTEAD_KEK_FILE`. With the restore configuration and database file still selected, start Signstead on unused loopback ports.

   ```bash
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 signstead serve
   ```

   From another terminal, run `curl --fail http://127.0.0.1:18082/readyz`. Verify the retained issuers and JWKS. Use a private HTTPS route with the original exact hostnames to check console and member sign-in, OIDC and MCP. Use `recovery reset-console EMAIL` for an existing instance administrator if necessary.
4. Reconcile changes made after the backup. Check administrator roles, project membership and permissions, disabled accounts, password and Passkey changes, and any long-lived client, resource or signing keys that were rotated or revoked. Lock or reset anything you cannot verify. Verify current control of each login domain, including the latest binding and retirement decisions, DNS, TLS, HTTPS routes and any CDN mappings. Replace stale pending DNS ownership challenges. Reissue needed invitations and recovery links after verifying recipients.
5. Coordinate with each relying party before reopening public ingress. Website sessions and business API keys are independent of Signstead, and already delivered ID tokens may still verify until expiry. Relying parties must handle those sessions and credentials themselves. Users make a new MCP connection and grant consent again.

### Member invitations and offboarding

Open **Members & invites** in an active project. Enter up to 50 addresses, choose the initial groups and validity, then copy each link to its recipient. The default is seven days. The whole batch is rejected if an address is invalid, appears twice after normalization, belongs to a disabled member or already has a pending link. Use the invitation history to revoke or explicitly replace a pending, expired or revoked link. Resending requires confirming the status shown in the invitation list. Existing members confirm their current password before accepting additional group membership with the same account.

Disabling a member preserves the account, passkeys, group membership and assignments. It immediately ends Signstead sessions, the member’s pending invitations and recovery links, website authorization credentials and MCP connections, including offline access. Enabling the account restores sign-in and its saved assignments. Websites manage local sessions they have already established.

### Pre-registered MCP access

In a project’s **MCP resources**, register the exact HTTPS resource URI and the scope identifiers and action descriptions it implements. Record the resource ID and one-time introspection secret. Register a dedicated confidential client under that resource with its exact HTTPS callback and permitted scope ceiling. The client details and one-time delivery show its registered token authentication method. MCP clients use `client_secret_basic`. The shared endpoint also supports `client_secret_post` for websites registered with that method. Give each intended member or group explicit permission for each operation. A client ceiling and a scope definition do not grant access.

Configure the resource to publish RFC 9728 protected resource metadata on its own host. Publish the exact resource URI, Signstead project issuer and supported scopes. Use the project’s OAuth authorization server discovery, authorization code, S256, an exact `resource` in both requests and `client_secret_basic` for exchange. Signstead asks the member to allow or deny the connection. The token carries only the approved resource scopes. Members can disconnect on their account page. Project administrators can revoke individual connections in the resource’s member connection list.

The resource uses its own HTTP Basic credential at the project’s `/oauth/introspect` for every protected request. Validate the issuer, audience, subject, expiry and current scope. Use the subject to check business object access separately. A disabled resource or revoked grant makes the token inactive. A missing or failing introspection endpoint should produce service unavailable and skip tool execution. Clients can revoke their own access tokens at `/oauth/revoke` with their registered credential. The browser account connection remains until disconnected or superseded.

Online access still uses five-minute resource tokens. To offer offline access, enable offline requests for the registered client and include `offline_access` alongside its requested operations. A separate unchecked option lets the member approve continued use for up to 30 days. `offline_access` requests consent and does not become a resource permission. The account page shows the client, permissions and expiry and can disconnect it.

An approved client sends `grant_type=refresh_token`, the current refresh token and the same `resource` to the token endpoint using HTTP Basic. Replace the stored refresh token after every successful response and serialize refreshes. If the server succeeded but the response was lost, retrying the same old token revokes the connection. Start authorization again and obtain fresh consent. Reuse of a consumed value revokes that connection and its access tokens. The family expires 30 days after the initial exchange. The client may send a subset of operations for the new access token. Disabling offline requests revokes the client’s offline connections while preserving its online connections. [OAuth refresh](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) · [Rotation and replay](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) · [Resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2)

The local MCP tests use a standalone resource with synthetic data and a test client.

### New API rc.52

The tested build uses `client_secret_post` and sends no PKCE challenge. Register a dedicated first-party client and enable the legacy PKCE exception for that client. Set New API’s server address to its public HTTPS origin. Register `https://<new-api-host>/oauth/oidc` as the exact callback and `https://<new-api-host>/login` as the login URL. Configure New API with the project’s discovery URL and the client credentials. It requests `openid profile email` and reads the email address from UserInfo. On this tested build, save the discovery URL and client credentials while OIDC is disabled, then enable OIDC and save again.

Signstead marks invitation email addresses with `email_verified: false`. The tested New API build accepts that address for initial account creation and uses `sub` as its local OIDC binding. Keep its configured issuer stable. If changing providers, verify existing bindings before changing the issuer.

## Audit events and retention

Instance administrators can open **Instance events** for instance-scoped events. Use **Audit** in a project for that project's events. Delegated administrators can query and export the projects they manage. Filter by action prefix, outcome, inclusive UTC dates or correlation ID. The JSON export includes up to 10,000 matching events and omits actors and targets. Narrow the filters for larger exports.

New events record the outcome of the logged operation and a random correlation ID shared by writes in the same database transaction. A denied request is shown when the application records that decision, such as denied MCP consent. Older events keep unknown outcomes and correlation IDs. The correlation links recorded events from one transaction. It does not track a user across separate requests. Views expose structured target identifiers and withhold free-form historical targets.

Audit retention is indefinite by default. Choose a retention period for your installation and use a fixed UTC cutoff. Before deleting anything, verify a protected backup and export required history in bounded date ranges. Use a maintenance window and connect as the PostgreSQL operator to the intended database. To preview, replace the example cutoff and run:

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z <<'SQL'
SELECT project_ref, count(*)
FROM audit_events WHERE created_at < :'cutoff'::timestamptz GROUP BY project_ref;
SQL
```

When the preview matches your chosen policy, use the same connection and cutoff in a transaction. Record the cutoff and affected count in your maintenance record. Use `ROLLBACK` if the count is unexpected.

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z
```

At the prompt, run the deletion and review the affected count before committing.

```sql
BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```

## Local verification

The browser test requires Rust, Bun 1.4.3, PostgreSQL CLI tools, OpenSSL, and `script`. Bun runs both the test runner and the local relying party. Install the pinned Playwright browser, then run the test from the checkout.

```sh
(cd frontend && bun install --frozen-lockfile && bun --bun x playwright install chromium --only-shell)
for suite in website members keys client-secrets runtime-recovery account-security project-profile audit-events security-context; do
  CARGO_BUILD_JOBS=1 tests/run-e2e.sh "e2e/$suite.spec.mjs" --workers=1 || exit 1
done
```

Run each suite in its own invocation so it can claim a fresh instance. For just the website suite, run `tests/run-e2e.sh` without arguments. The recovery suite also requires GnuPG. It encrypts a real dump, restores it to a second private PostgreSQL cluster, and switches the test fixture to that database after runtime revocation. Each invocation creates a private temporary PostgreSQL cluster, test TLS certificate, two project hosts, and a local OIDC relying party backed by a temporary SQLite business database. Set `PG_BIN`, `BUN`, or the `SIGNSTEAD_TEST_*` ports in the runner if needed.
