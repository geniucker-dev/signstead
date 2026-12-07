# Application and service integrations

[Home](../README.md) · English · [简体中文](integrations.zh-CN.md)

## First-party OIDC websites

1. In the project’s `/admin`, open **Applications → Add application → Web application**. Register the callback URLs. Set an optional HTTPS **Launch URL** to add a shortcut in the member portal.
2. Save the client ID and client secret in your website’s server-side configuration. Manually registered confidential client secrets are stored encrypted with the server KEK and can be revealed or copied again in `/admin` after confirming your identity (hidden automatically after 30 seconds; legacy secrets created before encrypted storage require one rotation first, and dynamically registered RFC 7591 client secrets are returned only at registration).
3. Assign the application to the intended members or groups and configure your OIDC library using the settings below.
4. Start sign-in at the website. Test access as an assigned member and verify that unauthenticated requests to protected pages and data are blocked.

| Setting | Value |
| --- | --- |
| Issuer | `https://id.example1.com` |
| Discovery URL | `https://id.example1.com/.well-known/openid-configuration` |
| Grant and PKCE | `authorization_code` with `S256` |
| Token endpoint authentication | `client_secret_basic` by default, or register `client_secret_post` explicitly |
| Callback URLs | 1–32 distinct HTTPS URIs. They match byte for byte, including case and query escaping. Exclude fragments, user info, wildcards, and OAuth response query keys. |
| OIDC scopes | Request `openid` and add `profile` or `email` if needed. |
| Language | Send a space-separated `ui_locales` list, such as `zh-Hans en-GB`. The member’s explicit choice takes precedence, followed by the requested list, browser preferences, and English. |

Use the OIDC library to verify the authorization response and ID token. Validate state, nonce, issuer, audience and expiry, and verify the signature against the issuer’s JWKS. When calling UserInfo, verify that its `sub` matches the ID token. Use `(issuer, sub)` as the account key and manage sessions and access to your own pages and APIs in the website.

Enable **Ask for consent** to have members approve the requested scopes. Signstead remembers approval for that member, client, and scope set. Send `prompt=consent` to ask again or `prompt=none` for a silent request, which returns `consent_required` if approval is needed. Members can remove approval in **Authorized connections**.

## Native and CLI apps

Choose **Native / CLI** for OIDC sign-in or **MCP / API client → Public (PKCE, no secret)** for a resource client. Open the system browser and use `S256` PKCE. The token authentication method is `none`. Include `client_id` in token and revocation requests.

Register an exact HTTPS callback or an HTTP loopback IP literal such as `http://127.0.0.1/callback` or `http://[::1]/callback`. Use the literal in place of `localhost`. The authorization request can use an OS-assigned port. The IP, path, and query must match the registration. Repeat the entire redirect URI, including the chosen port, in the token request. [RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)

## New API rc.52

1. Register a dedicated web application in Signstead. In **Advanced settings**, select `client_secret_post` and enable the legacy no-PKCE exception for this client.
2. Set the New API server address to its public HTTPS origin.
3. Register `https://<new-api-host>/oauth/oidc` as the callback. Assign the application to the intended Signstead members.
4. With OIDC disabled in New API, enter and save the project discovery URL and client credentials. Enable OIDC and save again.
5. Test first sign-in and repeat sign-in. Check how the installation handles an existing local account with the same email before opening access.

New API rc.52 reads email from UserInfo. Signstead reports invitation emails as `email_verified: false`. Treat `(issuer, sub)` as the stable identity and review local bindings before changing issuer. Link existing accounts through an explicit, verified process.

## MCP and protected APIs

1. In **API Resources**, register the endpoint’s exact HTTPS URI and define its operation scopes. Choose the access token format when you create the resource.
2. In **Applications**, register an **MCP / API client** with its callback URLs and allowed resource scopes, or enable dynamic registration on the resource.
3. Assign operation scopes to the members or groups that need access. A client can receive a scope only when the client binding allows it, the member has it, and the member consents.
4. Publish protected resource metadata on the API server. For `https://api.example.org/mcp`, serve it at `https://api.example.org/.well-known/oauth-protected-resource/mcp`. Set `resource` to the exact registered URI, list the project issuer in `authorization_servers`, and advertise `scopes_supported`. Include the metadata URL in the Bearer challenge for unauthenticated requests. [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
5. Discover authorization and token endpoints at the issuer’s `/.well-known/oauth-authorization-server`, which advertises `openid`, `profile`, and `email` alongside enabled resources’ operation scopes (plus `offline_access` when an active client binding or dynamic resource setting allows offline access). Use `S256` PKCE. MCP clients must send the canonical resource URI as `resource` to both `/oauth/authorize` and `/oauth/token`, including when refreshing a token. As a compatibility fallback for clients that omit `resource`, Signstead can infer it at authorization for a dedicated MCP or API client (`oidc_enabled = false`) bound to exactly one resource, and at the token endpoint from the authorization code or refresh token. Hybrid clients with OIDC sign-in enabled must send the exact `resource` at authorization to enter the resource flow. When the authorization request omits `scope` or sends only `offline_access`, Signstead requests all operation scopes configured on that binding. Signstead rejects an explicit empty `scope` or a request containing identity scopes without any operation scope. For MCP interoperability, clients can include `openid` with optional `profile`, `email`, and a `nonce` parameter alongside at least one MCP operation scope at `/oauth/authorize`. Signstead discloses the identity claims during consent and returns an `id_token` with the client ID as its audience at `/oauth/token`. The resource `access_token` and the top-level response `scope` carry only the granted operation scopes. Email in the signed resource access token is controlled by **Include member email in JWT access tokens**. UserInfo is available for website OIDC flows. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) [MCP authorization specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#resource-parameter-implementation)

### Verify access tokens on the resource

- **Opaque token.** Save the resource ID and its introspection secret (stored encrypted with the server KEK and revealable again in `/admin` after confirming your identity; legacy secrets created before encrypted storage require one rotation first). For each request, call `/oauth/introspect` over HTTPS using those credentials in HTTP Basic. Require `active: true`, the expected `iss` and `aud`, a valid `sub`, an unexpired `exp`, and the operation’s scope. Introspection checks for revocation and intersects the originally issued scopes with current grants. [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)
- **Signed JWT.** Fetch the issuer’s public keys from `/oauth/jwks` and select the key by `kid`. Verify the `typ: at+jwt` header, RS256 signature, exact `iss` and `aud`, valid `sub`, unexpired `exp`, and operation scope on each request. The JWT is valid for up to five minutes. Later tokens exclude scopes the member no longer has. Disconnecting prevents renewal. An already issued JWT can still pass local verification until it expires. If the resource maps accounts by email, enable **Include member email in JWT access tokens**. Signstead shows the email during consent and sets `email_verified: false`. Turning email sharing on for an existing resource requires members to authorize again.

In either mode, use `(iss, sub)` as the stable identity and enforce object-level permissions before running a tool.

| Result | Resource response |
| --- | --- |
| No valid token | `401` with a Bearer challenge |
| Valid token lacks the required scope | `403` with `insufficient_scope` |
| Introspection times out, fails, or returns an unusable result | `503`. Skip tool execution and perform fresh introspection on the next request. |

Members can disconnect in the portal. Project administrators can disconnect individual connections in the resource card.

### Dynamic Client Registration

Enable **Allow Dynamic Client Registration (RFC 7591)** on the resource to advertise `/oauth/register` in OAuth metadata. Clients can register callback URLs without an admin session. Signstead binds each registration to the project’s enabled resources that accept dynamic registration and their operation scopes. Member permissions and consent still govern access. Public clients must explicitly send `"token_endpoint_auth_method": "none"` and can use HTTPS or a loopback IP literal such as `127.0.0.1` or `[::1]` for their callback. Omitting the method defaults to `client_secret_basic`. Confidential clients must use HTTPS callbacks and authenticate with the secret returned at registration. [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html)

The registration endpoint accepts copied `scope` metadata that lists `openid`, `profile`, `email`, or `offline_access` alongside resource operation scopes. With **Allow dynamically registered clients to request offline access** enabled on a bound resource, a dynamic client can request `offline_access` and receive a refresh token even if it registered with `"grant_types": ["authorization_code"]`, as ChatGPT connectors do. The member still has to opt in using the separate consent checkbox.

The client appears in the admin workspace after a member approves a connection. Unapproved registrations without an active authorization request become eligible for automatic cleanup one hour after creation. Disabling dynamic registration removes unapproved clients’ bindings to that resource. Previously approved clients can still be managed from the workspace. Allow dynamic clients to request offline access only on resources where they need it.

For the local MCP Inspector web client, open it at `http://127.0.0.1:6274`. Inspector derives the OAuth callback from the page origin, and Signstead requires an IP literal for plain HTTP loopback callbacks. [MCP Inspector configuration](https://github.com/modelcontextprotocol/inspector/blob/main/docs/mcp-server-configuration.md)

### Personal access tokens

Use personal access tokens for MCP hosts, CLI tools, and CI or automation scripts that only support static `Authorization: Bearer <token>` headers—such as T3 Code’s `mcp_config.json` without `mcp-remote`, or headless agents that cannot run an interactive browser OAuth flow.

Personal access tokens are disabled by default. To use them:

1. In `/admin`, edit the API resource and enable **Allow personal access tokens**. From the resource card’s **Personal access tokens** section, project administrators can also use **Create token for my account →** to jump directly to `/account` for that resource (after assigning their own account at least one scope under **Member & group permissions**).
2. A member who holds at least one scope on that resource opens `/account` → **API resource access tokens**, clicks **Create token** on the resource, confirms their identity with a password or passkey, and selects the needed scopes and a 7-, 30-, or 90-day expiration (up to 5 active tokens per member per resource). Expand a resource row at any time to inspect or revoke existing tokens.
3. Signstead shows the token once along with a ready-to-paste `Authorization` header and `mcp_config.json` `headers` example:

```json
{
  "mcpServers": {
    "example": {
      "url": "https://api.example.org/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

`url` is prefilled from the registered API resource URI. Include the server’s MCP endpoint path (for example, `/mcp`) if it is mounted on a subpath.

Verification and revocation follow the resource’s access token format:

- **Opaque resources.** Each call is verified through `/oauth/introspect`. Revoking a token, narrowing permissions, changing the member’s password, completing account recovery, disabling the member, pausing or retiring the project, or turning off personal tokens, disabling, or deleting the resource takes effect immediately, and Signstead records the token’s last-used time.
- **Signed JWT resources.** Each token uses its own single-use RS256 signing key (`kid`) published in `/oauth/jwks` (up to 32 active JWT personal tokens per project), and the private key is discarded immediately after signing. Revoking the token, removing any of its scopes, changing the member’s password, completing account recovery, disabling the member, pausing or retiring the project, toggling **Include member email in JWT access tokens**, or turning off personal tokens, disabling, or deleting the resource immediately removes that `kid` from `/oauth/jwks`; API servers that cache JWKS may continue accepting the token briefly until their JWKS cache refreshes.

### Fast Note Sync Service (MCP)

1. In Signstead, create **Fast Note Sync MCP** as a **Signed JWT** resource with URI `https://fns.example.com/api/mcp`. Define `notes:read`, `notes:write`, `files:read`, `files:write`, and `vaults:read`. Assign the necessary scopes to the members or groups that will connect.
2. Enable **Allow Dynamic Client Registration (RFC 7591)** for connectors such as ChatGPT, Claude, and Cursor. To keep connections available beyond the five-minute JWT lifetime, also enable **Allow dynamically registered clients to request offline access**. ChatGPT can use this setting with `"grant_types": ["authorization_code"]` at registration and `openid email` alongside operation scopes at authorization. When resource email sharing is enabled, consent identifies both the resource access-token recipient and the client ID-token recipient. Signstead sets `email_verified: false` for invited addresses, and the FNS `email` and `email_or_fixed_uid` modes match existing accounts by email string alone. Before enabling email mapping for multiple users, independently verify that each invited Signstead member owns the matching FNS account. Then enable **Include member email in JWT access tokens**.
3. Apply the following settings in FNS `config.yaml`, substituting your public FNS origin and Signstead issuer. For a single-user installation, use `subject-mapping.mode: fixed_uid` with JWT email claims disabled and `subject-mapping.fixed-uid` set to the intended FNS user ID. All approved users then map to that account. [Fast Note Sync Service OAuth configuration](https://github.com/haierkeys/fast-note-sync-service/blob/master/docs/runbook/mcp-oauth-stytch.md)

```yaml
server:
  ext-api-url: "https://fns.example.com"
oauth:
  enabled: true
  resource: "https://fns.example.com/api/mcp"
  issuer: "https://login.example.com"
  jwks-url: "https://login.example.com/oauth/jwks"
  authorization-servers:
    - "https://login.example.com"
  scopes-supported: ["notes:read", "notes:write", "files:read", "files:write", "vaults:read"]
  required-scopes: ["notes:read", "files:read", "vaults:read"]
  subject-mapping:
    mode: email
    claim: email
  stytch:
    enabled: false
```

4. Restart FNS and add its `https://fns.example.com/api/mcp` URL to the MCP client. Sign in and approve access in Signstead.

If an MCP host cannot run OAuth or `mcp-remote` (for example T3 Code static headers), enable **Allow personal access tokens** on the Fast Note Sync API resource. Members can then create a scoped JWT personal token on `/account` and pass it directly via `Authorization: Bearer <token>` against the exact same FNS OAuth and JWKS configuration, without sharing short-lived OAuth refresh tokens across clients.

### Offline access and refresh tokens

Resource access tokens last up to five minutes. To keep a connection available offline, allow offline access for the client on that resource and include `offline_access` in the authorization request. The member can opt in separately for up to 30 days. Include operation scopes to request a subset of the configured scopes. With dynamic offline access enabled on the resource, a dynamically registered client can receive a refresh token with the member’s opt-in even if it registered with only `"grant_types": ["authorization_code"]`.

Send refresh requests to the token endpoint with the client’s registered authentication method.

| Form field | Value |
| --- | --- |
| `grant_type` | `refresh_token` |
| `refresh_token` | The current refresh token |
| `resource` | Required for MCP clients. Send the same canonical resource URI used at authorization. Signstead can infer it from the refresh token as a compatibility fallback. |
| `client_id` | Required for public clients |
| `scope` | Optional subset of previously approved operation scopes. You may repeat `offline_access`. Sending it alone preserves all currently eligible approved operation scopes. You may also echo previously approved OIDC identity scopes alongside operation scopes. The refresh response renews the resource `access_token` and `refresh_token` without reissuing an `id_token`. |

Serialize refreshes and replace the saved token after each success. Reusing a consumed token, including after a lost response, revokes the connection family and its opaque access tokens. Issued JWTs expire on their original schedule. Start a new authorization flow after a replay. The family has an absolute 30-day lifetime from the first exchange.
