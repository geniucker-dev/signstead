# Quick start

[Home](../README.md) · English · [简体中文](quickstart.zh-CN.md)

## Before you start

- Install Docker Compose, Bash, OpenSSL, and Python 3.
- Point two hostnames at your server, such as `admin.example.org` for the console and `id.example1.com` for the first project.
- Set up Caddy or another reverse proxy that can serve both hostnames over HTTPS.
- Have an OIDC-capable website ready to connect.

## 1. Configure the environment and initialize secrets

Clone the repository and copy the environment template. Run the remaining commands from the cloned directory.

```sh
git clone https://github.com/geniucker-dev/signstead.git && cd signstead
cp .env.example .env
```

Edit `.env` and set `SIGNSTEAD_ADMIN_HOST` to your console hostname. Compose defaults to `geniucker/signstead:latest`, which tracks the latest stable release. Set `SIGNSTEAD_IMAGE=geniucker/signstead:edge` to use development builds from `main`.

The default host bindings are `127.0.0.1:8080` and `127.0.0.1:8081`. If a port is in use, set the corresponding port variable. `SIGNSTEAD_PROJECT_HOSTS` can supply a comma-separated list of suggested hostnames. Set `SIGNSTEAD_DOMAIN_DNS` only when verifying an externally owned domain.

```sh
bash scripts/prepare-secrets.sh init
```

> [!IMPORTANT]
> Back up `secrets/signing_kek` offline before starting Signstead and keep `secrets/` at mode `0700`. If secrets are missing for an existing database, recover the originals.

> [!NOTE]
> If initialization leaves a `.new` file, remove it and retry only after the helper has stopped and you confirm the file is a hard link to the published file.

```sh
docker compose up -d
```

To use a source build, run `docker build -t geniucker/signstead:local .` and set `SIGNSTEAD_IMAGE=geniucker/signstead:local` before starting Compose.

## 2. Configure Caddy and check health

Add both sites to your `Caddyfile`, replacing the example hostnames. If you changed the host ports, update the upstream addresses to match. Reload Caddy.

```caddyfile
admin.example.org {
    reverse_proxy 127.0.0.1:8080
}

id.example1.com {
    reverse_proxy 127.0.0.1:8081
}
```

Signstead applies pending database migrations at startup. Both checks on the container's internal operations port, `8082`, should return `204 No Content`.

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

## 3. Claim the instance console

```sh
docker compose exec signstead signstead bootstrap-token
```

Open the one-time link from the terminal. Enter the first instance administrator’s email, set a password, and sign in to the console.

## 4. Create a project and activate its login domain

Create a project in the instance console. Give it a dedicated hostname, such as `id.example1.com`. Its OIDC issuer is `https://id.example1.com`.

- **Self-managed domain.** Enter the hostname and confirm that you control it and have configured HTTPS. You can activate it without publishing a TXT record or submitting a probe.
- **Externally owned domain.** Complete the TXT and HTTPS checks in [Custom login domains](administration.md#custom-login-domains).

## 5. Open project administration and connect a website

1. Leave the option to issue the initial project administrator invitation selected when activating the project. Open the invitation yourself or share it privately with the administrator. Set the password and continue to `https://id.example1.com/admin`.
2. Select **Applications → Add application → Web application**. Register the exact HTTPS callback URL. Add a **Launch URL** if you want a shortcut in the member portal.
3. Configure the website with the client ID, client secret, and discovery URL `https://id.example1.com/.well-known/openid-configuration`. Use authorization code flow with `S256` PKCE and `client_secret_basic`. The client secret is encrypted with the server KEK and can be revealed or copied again in `/admin` after confirming your identity (hidden automatically after 30 seconds).
4. Assign the application to your project account. Start OIDC sign-in from the website and confirm that you can reach its protected page.
5. Sign out of the website. In a private window, open a protected page and its data endpoint directly to confirm that unauthenticated access is blocked.

## Next steps

- Open **Account security** in the member portal to add a passkey. Leave the name blank for a device-based name you can change later. [Passkeys and account recovery](administration.md#passkeys-and-account-recovery)
- [Invite members and set up groups](administration.md#members-and-groups).
- [Connect an MCP service or protected API](integrations.md#mcp-and-protected-apis).
