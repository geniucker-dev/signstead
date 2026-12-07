# Signstead

English · [简体中文](README.zh-CN.md)

Signstead is a self-hosted, multi-tenant authentication and authorization service (OIDC / OAuth 2.0) built with Rust and PostgreSQL. It runs as a single binary, needs no additional services such as Redis, and includes English and Simplified Chinese interfaces.

- **Single sign-on (OIDC).** Give websites, native desktop and mobile apps, and command-line tools single sign-on with passwords and passkeys.
- **Authorization for services and tools (OAuth 2.0 / MCP).** Protect backend APIs and MCP services with fine-grained scopes, refresh token rotation, real-time token introspection, signed JWT (`at+jwt`) resource access tokens, RFC 7591 Dynamic Client Registration, and scoped personal access tokens.
- **Strong tenant isolation.** Each project is an independent tenant with its own HTTPS login domain, OIDC issuer, member directory, passkey RP ID, and RS256 signing keys.

## Multi-tenant architecture

Signstead provides two entry points for instance-wide infrastructure and day-to-day tenant administration.

- **Global console** (for example, `https://admin.example.org`). Instance administrators create projects, bind and verify login domains, enable or suspend projects, and handle project administrator handoffs and emergency recovery.
- **Project login domain** (for example, `https://id.example1.com`). Each tenant has its own domain. Members sign in at the root path, manage passwords, passkeys, and personal access tokens, and launch authorized apps. At `/admin`, project administrators manage the project's members, groups, OAuth apps, API resources, and audit logs.

## Documentation

For your first deployment, follow the **[Quick start](docs/quickstart.md)** to initialize the environment, configure the reverse proxy, and set up sign-in for your first website.

| Topic | Contents |
| --- | --- |
| [Quick start](docs/quickstart.md) | Deploy with Docker Compose, configure Caddy as the reverse proxy, claim the console, and connect your first website |
| [Project and member administration](docs/administration.md) | [Custom login domains](docs/administration.md#custom-login-domains) · [Pause or retire a project](docs/administration.md#pause-resume-or-retire-a-project) · [Administrator handoff](docs/administration.md#administrators-and-project-handoff) · [Members and groups](docs/administration.md#members-and-groups) · [Passkeys and recovery](docs/administration.md#passkeys-and-account-recovery) |
| [Application and service integrations](docs/integrations.md) | [OIDC websites](docs/integrations.md#first-party-oidc-websites) · [Native and CLI apps](docs/integrations.md#native-and-cli-apps) · [New API rc.52](docs/integrations.md#new-api-rc52) · [MCP and protected APIs](docs/integrations.md#mcp-and-protected-apis) |
| [Instance operations](docs/operations.md) | [Versions and upgrades](docs/operations.md#versions-and-upgrades) · [Rotate signing keys](docs/operations.md#rotate-a-project-signing-key) · [Rotate the KEK](docs/operations.md#rewrap-storage-with-a-new-kek-version) · [Backup and isolated recovery](docs/operations.md#backup-and-isolated-recovery) · [Audit retention](docs/operations.md#audit-events-and-retention) |
| [System architecture and security design (Simplified Chinese)](docs/design.md) | Tenant isolation boundaries, domain lifecycle, real-time permission evaluation, protocol contracts, and runtime security |

## Local development and tests

```sh
cargo test --locked
(cd frontend && bun install --frozen-lockfile && bun test && bun run build)
```

To include the database integration test, set `SIGNSTEAD_TEST_DATABASE_URL` to a disposable PostgreSQL database where the test user can create schemas, then rerun the Rust tests.

Run browser tests with Bun, PostgreSQL client tools, OpenSSL, `script`, and Playwright Chromium. Pass a spec path to run an individual suite, or `--all` to build the UI and Rust binary once and run every E2E suite sequentially in isolated temporary instances. During iterative debugging, set `SIGNSTEAD_E2E_SKIP_BUILD=1` to reuse an existing `frontend/dist` and `target/debug/signstead` build.

```sh
(cd frontend && bun --bun x playwright install chromium --only-shell)
tests/run-e2e.sh
tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
tests/run-e2e.sh --all
SIGNSTEAD_E2E_SKIP_BUILD=1 tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
```

The window focus tests on Linux use full Chromium and Xvfb (`tests/run-e2e.sh --all` runs them under Xvfb and full Chromium automatically when available).

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

## License

Signstead is licensed under the [Mozilla Public License 2.0](LICENSE) (MPL-2.0).

Third-party components retain their respective licenses.

| Component | License and source |
| --- | --- |
| `webauthn-rs 0.6.2` | MPL-2.0 · [Upstream release source](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d) |
| `crypto-glue 0.2.3` | MPL-2.0 · [Upstream source archive](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) |
| Modified SQLx 0.8.6 | `MIT OR Apache-2.0` · [sqlx-core](vendor/sqlx-core-0.8.6) · [sqlx-postgres](vendor/sqlx-postgres-0.8.6) |

The upstream SQLx archive hashes are in [patches/sqlx-0.8.6.sha256](patches/sqlx-0.8.6.sha256). Pass the directory containing the cached archives to [tests/check-sqlx-vendor.sh](tests/check-sqlx-vendor.sh) to verify the vendored sources.
