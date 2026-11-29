# Signstead

Signstead provides project-scoped website sign-in. This increment supports console claiming, operator-reserved HTTPS project domains, member invitations, and explicitly assigned first-party OIDC websites.

## Install

Set `SIGNSTEAD_ADMIN_HOST` and `SIGNSTEAD_PROJECT_HOSTS` in `.env` to the exact console host and a comma-separated list of project hosts that you control. Install Docker Compose and generate deployment secrets once from the checkout.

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

Configure the [HTTPS edge](https://caddyserver.com/docs/caddyfile/options#strict_sni_host) for each exact public name and keep both application ports on loopback. Avoid logging sensitive request query strings. For example, substitute your own names in these Caddy sites.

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
login.personal.example.org {
    reverse_proxy 127.0.0.1:8081 {
        header_up -Forwarded
        header_up -X-Forwarded-Host
        header_up -X-Forwarded-Proto
        header_up Host login.personal.example.org
    }
}
```

Run `docker compose exec signstead signstead bootstrap-token` in a terminal. Open the one-time URL and set the console password. Create a project with a reserved host. Open its probe through the public HTTPS route and copy the expected response after verifying the certificate and the exact host in the address bar. Submit it in the console to activate the issuer.

Invite yourself from Members & invites and accept the link on the project host. Register your website under Applications, record its one-time client secret, and assign the website to your project member. Configure the website for its exact callback, authorization code, S256, `client_secret_basic` and project discovery. Start sign-in at the website's login endpoint.

To return to the console, open the root of your admin host. Members can open the root of their project's login host to see their account and assigned websites.

From **Administrators**, an instance administrator can invite another instance administrator or delegate one or more active projects to a console account. Existing console accounts sign in and confirm their password before accepting. If instance administrators lose access, run `docker compose exec signstead signstead recovery reset-console <email>` in an interactive terminal. Open the private 30-minute link to reset the named administrator’s password. The account keeps its identity and the recovery revokes its previous console sessions.

### New API rc.52

The tested build uses `client_secret_post` and sends no PKCE challenge. Register a dedicated first-party client and enable the legacy PKCE exception for that client. Set New API’s server address to its public HTTPS origin. Register `https://<new-api-host>/oauth/oidc` as the exact callback and `https://<new-api-host>/login` as the login URL. Configure New API with the project’s discovery URL and the client credentials. It requests `openid profile email` and reads the email address from UserInfo. On this tested build, save the discovery URL and client credentials while OIDC is disabled, then enable OIDC and save again.

Signstead marks invitation email addresses with `email_verified: false`. The tested New API build accepts that address for initial account creation and uses `sub` as its local OIDC binding. Keep its configured issuer stable. If changing providers, verify existing bindings before changing the issuer.

## Local verification

The browser test requires Rust, Bun 1.4.3, PostgreSQL CLI tools, OpenSSL, and `script`. Bun runs both the test runner and the local relying party. Install the pinned Playwright browser, then run the test from the checkout.

```sh
(cd frontend && bun install --frozen-lockfile && bun --bun x playwright install chromium --only-shell)
tests/run-e2e.sh
```

The runner creates a private temporary PostgreSQL cluster, test TLS certificate, two project hosts, and a local OIDC relying party backed by a temporary SQLite business database. Set `PG_BIN`, `BUN`, or the `SIGNSTEAD_TEST_*` ports in the runner if needed.
