# Deploy and sign in to your first website

[Home](../README.md) · English · [简体中文](quickstart.zh-CN.md)

## 1. Configure `.env` and generate secrets

Push a `v*` version tag, for example `git tag v0.1.0 && git push origin v0.1.0`. CI runs verification, publishes the `linux/amd64` and `linux/arm64` images to Docker Hub, then queues the release. The release job refreshes Git tags before assigning floating image tags and creates a GitHub Release with notes generated from the commit history. Use `vMAJOR.MINOR.PATCH` with an optional SemVer prerelease suffix and omit `+build` metadata for Docker tag compatibility. The highest stable version updates `geniucker/signstead:latest` and becomes GitHub’s Latest Release. Rerun an older tag from GitHub Actions to publish its versioned image and update or create its GitHub Release. The run preserves `:latest` and any floating version tags already reserved for higher versions. Each push to `main` updates `geniucker/signstead:edge`.

Compose defaults to `latest`, which is recommended for production. To use development builds, including before the first stable release, set `SIGNSTEAD_IMAGE=geniucker/signstead:edge` in `.env`. To pin a release or an exact image, set `SIGNSTEAD_IMAGE` to a version tag or a digest reference such as `geniucker/signstead@sha256:<digest>`.

Clone or extract the repository on your deployment server, create `.env` in the root directory containing `compose.yaml`, and run the commands below from that directory.

Point DNS A, AAAA, or CNAME records for your console hostname (`admin.example.org`) and your project login hostname (`id.example1.com`) to your deployment edge so HTTPS certificates can be issued.

Set `SIGNSTEAD_ADMIN_HOST` in `.env`:

```env
SIGNSTEAD_ADMIN_HOST=admin.example.org
```

`SIGNSTEAD_PROJECT_HOSTS` is optional (for example, as a comma-separated suggestion list for self-managed domains). `SIGNSTEAD_DOMAIN_DNS` (set to `IP:TCP_PORT`, using brackets for IPv6, of a trusted recursive resolver reachable from Signstead) is only needed if you verify a domain owned by someone else via DNS TXT.

Both application ports bind to host loopback (`127.0.0.1`) by default: `SIGNSTEAD_ADMIN_PORT` defaults to `8080` (console) and `SIGNSTEAD_AUTH_PORT` defaults to `8081` (project sign-in). If those default ports are already in use on the host, you can optionally add custom host ports to `.env`:

```env
SIGNSTEAD_ADMIN_PORT=18080
SIGNSTEAD_AUTH_PORT=18081
```

Make sure Docker Compose (with `!reset`/`!override` and JSON config support), Bash, OpenSSL, Python 3 (with `os.link` and `os.unlink`), GNU-compatible `stat -c`, `mkdir`, `chmod`, `cat`, `wc`, and `tr` are available on the host, then initialize the database credentials and key encryption key (KEK) once from the repository root:

```sh
bash scripts/prepare-secrets.sh init
```

Back up `secrets/signing_kek` offline alongside your recovery materials before starting the stack. Keep the `secrets` directory private; `init` rejects an existing `secrets` directory that is a symlink or has group/other permissions without modifying or writing files. If an interrupted run leaves `secrets/database_url.new` or `secrets/signing_kek.new`, `init` stops without changing files; when no preparation process is running, remove a pending path only if it is confirmed to be a hard link to the regular published file (keep any unconfirmed file for inspection) and retry `init`.

After initialization succeeds and the offline backup is saved, start the services:

```sh
docker compose up -d
```

For a local build from source, run `docker build -t geniucker/signstead:local .` and set `SIGNSTEAD_IMAGE=geniucker/signstead:local` in `.env` before starting Compose.

Normal starts and upgrades reuse existing secrets; do not run initial startup in parallel with first initialization. `init` accepts a complete, readable legacy layout without changing it. If the `secrets` layout is partial, or if no `secrets` directory exists but the selected PostgreSQL volume already exists, `init` stops without filling missing paths—recover the original secrets before proceeding.

## 2. Check container health and configure Caddy

Signstead runs pending database migrations before opening its listeners. Check liveness and readiness on container loopback port `8082`:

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

Add these two site blocks to your existing `Caddyfile` and keep both application ports on host loopback (`8080` for console and `8081` for project auth by default; the container's internal operations check still uses `8082`). If you set `SIGNSTEAD_ADMIN_PORT=18080` and `SIGNSTEAD_AUTH_PORT=18081` in `.env`, update the two `reverse_proxy` targets to `127.0.0.1:18080` and `127.0.0.1:18081`. Avoid logging sensitive query strings, and replace `admin.example.org` and `id.example1.com` with hostnames you control. Caddy's HTTP upstream preserves `Host` by default ([`reverse_proxy` defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults)).

```caddyfile
admin.example.org {
    reverse_proxy 127.0.0.1:8080
}

id.example1.com {
    reverse_proxy 127.0.0.1:8081
}
```

For an existing deployment, after changing ports in `.env`, run `docker compose up -d signstead` from the original project directory (passing the same `-f` files or `-p` project name if your deployment uses them) to apply the new port mapping, then reload the updated Caddy sites using your existing method. For an independent-owner domain using DNS TXT, you can prepare the Caddy site and verify the TXT record in either order; Signstead provides the HTTPS activation probe value after TXT verification succeeds.

## 3. Claim the console

Run the bootstrap command in a terminal, open the one-time URL, enter the administrator email, and set and confirm the password to claim the console:

```sh
docker compose exec signstead signstead bootstrap-token
```

Signing in to the console completes the instance setup.

## 4. Activate a project domain

Each project uses the exact login hostname you configure—for example, `id.example1.com` for one project and `id.example2.com` for a second. The first project's issuer is `https://id.example1.com`.

- **Self-managed domain (default)**: Create and enable the project in the console as an instance administrator by entering your login hostname (`id.example1.com`) and confirming that you control it and have configured its HTTPS routing and certificate. No DNS TXT record or manual HTTPS probe is required for self-managed domains (real DNS, TLS certificate, and reverse proxy routing must still be in place).
- **Independent domain owner**: Follow [Custom login domains](administration.md#custom-login-domains) to reserve the name, publish and verify the TXT record, confirm the HTTPS probe, and activate the issuer, then return to the next step.

## 5. Invite yourself and sign in to your first website

1. Keep **Issue initial project admin invitation upon activation** selected in the instance console. After activation, use **Open activation link** if the invitation is for you, or privately share the link with the intended administrator. Accept it on the project host and continue to `https://id.example1.com/admin`.
2. Under **Applications**, choose **Add application → Web application** and enter the exact HTTPS redirect URIs. Add an optional **Launch URL** to show a shortcut in the member portal.
3. Copy the client ID, the one-time client secret, and the project discovery URL (`https://id.example1.com/.well-known/openid-configuration`) into your website configuration, using authorization code flow with `S256` and `client_secret_basic`.
4. Assign the website to your project member account.
5. Start sign-in from your website's login endpoint and confirm you reach the protected page.
6. Sign out of the website, then open the protected URL in a new private window to verify that direct access triggers sign-in or is rejected.

Use `https://admin.example.org` for instance operations and `https://id.example1.com/admin` for project administration. Members can open `https://id.example1.com` to view their account, launch assigned applications with a Launch URL, and manage saved authorizations.

To register a passkey, open **Account security** and select **Add passkey**. Leave the name blank to let Signstead name it from your authenticator or device. You can rename it later.

For API and MCP integrations, register the protected endpoint under **API Resources**, then register and authorize a client under **Applications**. Migration 0026 preserves IDs and existing connections when upgrading. See [Pre-registered MCP access](integrations.md#pre-registered-mcp-access).
