# Application and service integrations

[Home](../README.md) · English · [简体中文](integrations.zh-CN.md)

## First-party OIDC websites

1. In the project’s `/admin`, open **Applications → Add application → Web application**. Register the callback URLs. Set an optional HTTPS **Launch URL** to add a shortcut in the member portal.
2. Save the client ID and the one-time client secret in your website’s server-side configuration.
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

1. In **API Resources**, register the endpoint’s exact HTTPS URI and supported scopes. Save its resource ID and one-time introspection secret.
2. In **Applications**, register an **MCP / API client** with its callback URLs. Select the resource and the scopes the client may request. Confidential clients authenticate as registered. Public clients use `none`.
3. Grant concrete scopes to members or groups on the resource. A scope is available only where the client’s ceiling, member permissions, and member consent overlap.
4. On the resource server, publish protected resource metadata. For a resource at `https://api.example.org/mcp`, serve it at `https://api.example.org/.well-known/oauth-protected-resource/mcp`. Set `resource` to the exact registered URI, list the project issuer in `authorization_servers`, and advertise `scopes_supported`. Include the metadata URL in the Bearer challenge for unauthenticated requests. [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
5. Discover endpoints at the project’s `/.well-known/oauth-authorization-server`. Send the exact `resource` in both authorization and code exchange requests, use `S256` PKCE, and request only operation scopes. The member reviews the connection before Signstead issues an opaque access token. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)
6. On every protected request, call the project’s `/oauth/introspect` over HTTPS using the resource ID and secret in HTTP Basic. Require `active: true`, the expected `iss` and `aud`, a valid `sub`, an unexpired `exp`, and the operation’s scope. Check object-level access with `(iss, sub)` before execution. [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)

| Result | Resource response |
| --- | --- |
| No valid token | `401` with a Bearer challenge |
| Active token lacks the required scope | `403` with `insufficient_scope` |
| Introspection times out, fails, or returns an unusable result | `503`. Skip tool execution and require a fresh introspection on the next request. |

Members can disconnect in the portal. Project administrators can revoke individual connections in the resource card.

### Offline access and refresh tokens

Resource access tokens last five minutes. To keep a connection available offline, allow offline access for the client on that resource and include `offline_access` in the authorization request. The member can opt in separately for up to 30 days. Request the operation scopes alongside it.

Send refresh requests to the token endpoint with the client’s registered authentication method.

| Form field | Value |
| --- | --- |
| `grant_type` | `refresh_token` |
| `refresh_token` | The current refresh token |
| `resource` | The original exact resource URI |
| `client_id` | Required for public clients |
| `scope` | Optional subset of previously approved operation scopes |

Serialize refreshes and replace the saved token after each success. Reusing a consumed token, including after a lost response, revokes the entire connection family and its access tokens. Start a new authorization flow after a replay. The family has an absolute 30-day lifetime from the first exchange.
