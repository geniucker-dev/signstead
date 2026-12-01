# Signstead

English · [简体中文](README.zh-CN.md)

Signstead provides project-scoped sign-in for OIDC applications and OAuth authorization for API and MCP services. At `https://id.example1.com/admin`, project administrators manage OAuth clients and redirect URIs under **Applications** and protected services, scopes, and member permissions under **API Resources**. Each project has a dedicated HTTPS login domain, member directory, and signing keys.

The instance console handles project domains, lifecycle, initial administrator handoff, and emergency access. Project administrators sign in with their project account and manage the project on its login domain.

The console and member portal follow the browser language by default and support English and Simplified Chinese. Use the language menu to select a language explicitly.

## Quick start

To deploy Signstead and sign in to your first website, you need Docker Compose, a console hostname, a project login hostname, an HTTPS edge, and a website to connect.

- [Deploy and sign in to your first website](docs/quickstart.md)

## Tasks

- **Domains and lifecycle**: [Bind or verify a project domain](docs/administration.md#custom-login-domains) · [Pause or resume a project](docs/administration.md#pause-or-resume-a-project)
- **Administrators and members**: [Invite administrators and hand off projects](docs/administration.md#administrators-and-project-handoff) · [Invite and offboard members](docs/administration.md#member-invitations-and-offboarding) · [Passkeys and member recovery](docs/administration.md#passkeys-and-recovery)
- **Integrations**: [Connect an OIDC website](docs/integrations.md#first-party-oidc-websites) · [Configure New API rc.52](docs/integrations.md#new-api-rc52) · [Set up pre-registered MCP access](docs/integrations.md#pre-registered-mcp-access)
- **Operations**: [Reset a console administrator](docs/operations.md#reset-a-console-administrator) · [Rotate a project's signing key](docs/operations.md#rotate-a-projects-signing-key) · [Rewrap encrypted storage with a new KEK](docs/operations.md#rewrap-encrypted-storage-with-a-new-kek-version) · [Back up and restore an instance](docs/operations.md#restore-an-instance-from-backup) · [Audit events and retention](docs/operations.md#audit-events-and-retention)

## Local verification

Run the Rust tests and build both frontend bundles:

```sh
cargo test --locked
(cd frontend && bun test && bun run build)
```

Set `SIGNSTEAD_TEST_DATABASE_URL` to a disposable PostgreSQL database where the test role can create schemas to include the migration and OAuth integration test. It creates a temporary schema, upgrades seeded version 0023 data through 0024, 0025, and 0026, and drives the console and project routers. Migration 0026 preserves registered client IDs, resource IDs, redirects, secrets, and existing connections while allowing each client to access multiple resources.

The browser test suite requires Rust, Bun 1.4.3, PostgreSQL CLI tools, OpenSSL, and `script`. Bun runs both the test runner and the local relying party. Install the pinned Playwright browser, then run the suites from the checkout:

```sh
(cd frontend && bun install --frozen-lockfile && bun --bun x playwright install chromium --only-shell)
for suite in website applications members keys client-secrets runtime-recovery account-security project-profile audit-events security-context domain-recovery operator-domain-binding operator-domain-upgrade; do
  CARGO_BUILD_JOBS=1 tests/run-e2e.sh "e2e/$suite.spec.mjs" --workers=1 || exit 1
done
```

The two native window focus suites need full Chromium, Xvfb, and the X11 focus driver. Run them separately with the following commands.

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    CARGO_BUILD_JOBS=1 xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

Run each suite in its own invocation so it claims a fresh instance. Each invocation creates a private temporary PostgreSQL cluster, test TLS certificate, two project hosts, and a local OIDC relying party backed by a temporary SQLite database; the local test website uses synthetic data to check both sign-in and direct access to its protected page and data, separate from the standalone synthetic MCP resource and client. To run only the website suite, execute `tests/run-e2e.sh` without arguments. The recovery suite also requires GnuPG: it encrypts a dump, restores it to a second temporary PostgreSQL cluster, and switches the fixture to that database after runtime revocation. Set `PG_BIN`, `BUN`, or the `SIGNSTEAD_TEST_*` ports in the runner if needed.

## Third-party notices

Signstead uses [webauthn-rs 0.6.2](https://docs.rs/crate/webauthn-rs/0.6.2) under MPL-2.0. Release source for the library and related WebAuthn crates is available from [upstream](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d). The transitive [crypto-glue 0.2.3 source archive](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) is the unmodified release pinned in `Cargo.lock` and is licensed under the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/). The selected RustCrypto backend uses the existing Rust image.

Signstead also includes modified copies of SQLx 0.8.6 ([`sqlx-core`](vendor/sqlx-core-0.8.6) and [`sqlx-postgres`](vendor/sqlx-postgres-0.8.6)) under `MIT OR Apache-2.0` (either license applies), with upstream archive checksums recorded in [`patches/sqlx-0.8.6.sha256`](patches/sqlx-0.8.6.sha256). Maintainers can verify the vendored tree against cached crates with [`tests/check-sqlx-vendor.sh`](tests/check-sqlx-vendor.sh).
