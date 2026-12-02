# Signstead

English · [简体中文](README.zh-CN.md)

Signstead is a self-hosted identity and authorization service built with Rust and PostgreSQL. It runs as a single binary, requires no Redis, and issues invitation and recovery links from the console so you can deploy without an external SMTP service.

- Give web and native apps project-scoped OIDC sign-in with passwords and passkeys.
- Protect APIs and MCP tools with scoped OAuth 2.0 access and token introspection.
- Use the console and member portal in English or Simplified Chinese.

## How Signstead is organized

| Plane | Address and default host port | Who uses it |
| --- | --- | --- |
| Instance console | `https://admin.example.org` · `127.0.0.1:8080` | Instance administrators create projects, bind and verify login domains, manage project lifecycle, and handle administrator handoff and emergency recovery. |
| Project login | `https://id.example1.com` · `127.0.0.1:8081` | Members sign in, manage passwords, passkeys and active sessions, launch assigned apps, and disconnect authorized apps. |
| Project administration | `https://id.example1.com/admin` · same project listener | Project administrators use the overview, register applications and API resources, assign access, manage members, invitations and groups, and review audit events. |

Each project has its own HTTPS hostname, OIDC issuer, member directory, passkey RP ID, and RS256 signing keys.

## Quick start

From the checkout, set your console hostname and initialize the secrets.

```sh
printf '%s\n' 'SIGNSTEAD_ADMIN_HOST=admin.example.org' > .env
bash scripts/prepare-secrets.sh init
```

Back up `secrets/signing_kek` offline (keeping `secrets/` at `0700`), then start the stack and claim the console:

```sh
docker compose up -d
docker compose exec signstead signstead bootstrap-token
```

**Follow the [quick start](docs/quickstart.md)** for DNS, HTTPS, the offline key backup, and your first website sign-in.

## Documentation

| Task | Guide |
| --- | --- |
| Bring up the instance | [Configure Caddy and check health](docs/quickstart.md#2-configure-caddy-and-check-health) |
| Run a project | [Verify a login domain](docs/administration.md#custom-login-domains) · [Pause or retire a project](docs/administration.md#pause-resume-or-retire-a-project) · [Hand off administration](docs/administration.md#administrators-and-project-handoff) · [Invite and offboard members](docs/administration.md#members-and-groups) |
| Connect an app or service | [OIDC website](docs/integrations.md#first-party-oidc-websites) · [Native or CLI app](docs/integrations.md#native-and-cli-apps) · [New API rc.52](docs/integrations.md#new-api-rc52) · [MCP and protected APIs](docs/integrations.md#mcp-and-protected-apis) |
| Maintain or recover an instance | [Versions and upgrades](docs/operations.md#versions-and-upgrades) · [Rotate signing keys](docs/operations.md#rotate-a-project-signing-key) · [Rotate the KEK](docs/operations.md#rewrap-storage-with-a-new-kek-version) · [Backup and recovery](docs/operations.md#backup-and-isolated-recovery) · [Audit retention](docs/operations.md#audit-events-and-retention) |
| Understand the architecture | [System architecture and security design (简体中文)](docs/design.md#产品定位与隔离边界) |

## Local development and tests

```sh
cargo test --locked
(cd frontend && bun install --frozen-lockfile && bun test && bun run build)
```

To include the database integration test, set `SIGNSTEAD_TEST_DATABASE_URL` to a disposable PostgreSQL database where the test user can create schemas, then rerun the Rust tests.

Run browser tests with Bun, PostgreSQL client tools, OpenSSL, `script`, and Playwright Chromium. Pass a spec path to run an individual suite.

```sh
(cd frontend && bun --bun x playwright install chromium --only-shell)
tests/run-e2e.sh
tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
```

The window focus tests on Linux use full Chromium and Xvfb.

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

## Third-party licenses

| Component | License and source |
| --- | --- |
| `webauthn-rs 0.6.2` | MPL-2.0 · [Upstream release source](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d) |
| `crypto-glue 0.2.3` | MPL-2.0 · [Upstream source archive](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) |
| Modified SQLx 0.8.6 | `MIT OR Apache-2.0` · [sqlx-core](vendor/sqlx-core-0.8.6) · [sqlx-postgres](vendor/sqlx-postgres-0.8.6) |

The upstream SQLx archive hashes are in [patches/sqlx-0.8.6.sha256](patches/sqlx-0.8.6.sha256). Use [tests/check-sqlx-vendor.sh](tests/check-sqlx-vendor.sh) to verify the vendored sources against the cached archives.
