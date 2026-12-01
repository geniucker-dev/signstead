# Integrations

[Home](../README.md) · English · [简体中文](integrations.zh-CN.md)

## First-party OIDC websites

Your website controls its own protected pages, data, and existing session authorization; Signstead handles OIDC sign-in.

1. Under **Applications** in the Signstead console, register your website with its exact HTTPS callback URL and same-origin login URL, and confirm trust for that first-party website.
2. Record the client ID and the one-time client secret.
3. Assign the website to the intended project members.
4. Configure your website with:
   - Client ID and one-time client secret
   - Discovery URL: `https://id.example1.com/.well-known/openid-configuration`
   - Flow: authorization code with `S256` PKCE
   - Token authentication: `client_secret_basic` (or `client_secret_post` if registered with that method)
   - Exact callback URL matching the registration in Signstead
5. Start sign-in at the website's login endpoint.

## New API rc.52

The tested New API build uses `client_secret_post` and sends no PKCE challenge.

1. Register a dedicated first-party client in Signstead, select `client_secret_post` as its token authentication method, and enable the legacy PKCE exception for that client.
2. Set New API's server address to its public HTTPS origin.
3. Register `https://<new-api-host>/oauth/oidc` as the exact callback and `https://<new-api-host>/login` as the login URL, and assign this application to the intended project member under **Applications** in Signstead.
4. In New API, save the project's discovery URL and client credentials while OIDC is disabled, then enable OIDC and save again.
5. Test sign-in from New API as the assigned member.

New API requests `openid profile email` and reads the email address from UserInfo. Signstead marks invitation email addresses with `email_verified: false`; the tested New API build accepts that address for initial account creation and uses `sub` as its local OIDC binding. Keep the configured issuer stable, and verify existing bindings before changing providers or issuers.

## Pre-registered MCP access

1. Under **Optional integrations → MCP authorization** in the project sidebar, register the exact HTTPS resource URI along with the scope identifiers and action descriptions it implements. Record the resource ID and one-time introspection secret.
2. Register a dedicated confidential client under that resource with its exact HTTPS callback and permitted scope ceiling. MCP clients use `client_secret_basic`.
3. Grant each intended member or group explicit permission for each operation. A client scope ceiling and a scope definition alone do not grant access.
4. Configure the resource to publish RFC 9728 protected resource metadata on its own host, advertising the exact resource URI, Signstead project issuer, and supported scopes.
5. Use the project's OAuth authorization server discovery, authorization code flow with `S256`, an exact `resource` parameter in both authorization and token requests, and `client_secret_basic` for token exchange. Signstead asks the member to allow or deny the connection, and issues tokens carrying only the approved resource scopes.
6. The resource authenticates with its own HTTP Basic credential at the project's `/oauth/introspect` endpoint for every protected request, validates issuer, audience, subject, expiry, and current scope, and checks business object access using the subject. A disabled resource or revoked grant makes the token inactive; if introspection fails or is unavailable, return service unavailable and skip tool execution.

Members can disconnect on their account page, and project administrators can revoke individual connections in the resource's member connection list. Clients can revoke their own access tokens at `/oauth/revoke` with their registered credential; the browser account connection remains until disconnected or superseded.

### Offline access and refresh tokens

Online resource tokens last five minutes. To offer offline access:

1. Enable offline requests for the registered client and include `offline_access` alongside its requested operations. A separate unchecked option lets the member approve continued use for up to 30 days. `offline_access` requests consent and does not become a resource permission. The account page shows the client, permissions, and expiry and can disconnect it.
2. To refresh, the approved client sends `grant_type=refresh_token`, the current refresh token, and `resource` set to the original resource URI to the token endpoint using HTTP Basic; all three parameters are required on every refresh. To narrow the permissions of the new access token, also pass an optional `scope` parameter containing a subset of the previously approved operations; do not replace or omit `resource`.
3. Replace the stored refresh token after every successful response and serialize refreshes. If the server succeeded but the response was lost, retrying the old token revokes the connection; start authorization again and obtain fresh consent.

Reuse of a consumed refresh token revokes the connection and its access tokens. The refresh token family expires 30 days after the initial exchange. Disabling offline requests revokes the client's offline connections while preserving its online connections.

References: [OAuth refresh](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) · [Rotation and replay](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) · [Resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2)
