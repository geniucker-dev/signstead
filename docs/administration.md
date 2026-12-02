# Administration

[Home](../README.md) · English · [简体中文](administration.zh-CN.md)

## Custom login domains

For a self-managed domain, an instance administrator creates or activates the project directly by entering the login hostname and confirming control and HTTPS configuration (preconfigured hosts in `SIGNSTEAD_PROJECT_HOSTS` are available as suggestions; requires recent password or passkey authentication). No DNS TXT record or probe is needed.

For an independent domain owner, use the DNS TXT and HTTPS probe flow below. Make sure the custom hostname is not listed in `SIGNSTEAD_PROJECT_HOSTS` (other pre-reserved hostnames can remain in that list), and configure `SIGNSTEAD_DOMAIN_DNS` in `.env` with the `IP:TCP_PORT` (use brackets for IPv6) of a trusted recursive resolver reachable from Signstead. If you edit `.env`, recreate the Signstead container using the same Compose files as your current deployment (including any KEK override file if adopted); see [Configure `.env` and generate secrets](quickstart.md#1-configure-env-and-generate-secrets).

For a custom login host, create a draft with the full DNS name in the instance console. The instance administrator reserves the name for 24 hours and can release a draft reservation to change its candidate.

1. While verification is pending, the instance administrator copies the record name, type, and value from **Infrastructure & handoff**. For `id.example1.com`, the TXT record name is `_signstead.id.example1.com`.
2. Relay the record details to the person who manages the external DNS zone so the DNS administrator publishes the generated TXT record and points the exact login host at the instance ingress using the A, AAAA, or CNAME record agreed with the instance administrator.
   - The instance administrator can replace the challenge to invalidate the old value. An older challenge that has no displayed value can also be replaced here.
3. Once the TXT record is publicly resolvable, notify the instance administrator to click **Verify DNS TXT** in the project overview and confirm domain ownership.
4. Ensure the exact HTTPS site is configured in Caddy (see [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy); Caddy can be prepared ahead of time, and Signstead provides the probe value after TXT verification succeeds). Confirm the probe through the public route with normal certificate validation:

   ```sh
   curl --silent --show-error --fail --proto '=https' --connect-timeout 3 --max-time 5 --max-filesize 256 -w '\n%{http_code}\n' 'https://id.example1.com/.well-known/signstead-domain-verify'
   ```

5. Confirm HTTP 200, copy the probe value, and have the instance administrator submit it in the console to activate the issuer.
6. Remove the TXT record after activation.

If you are following the initial setup, continue to [Accept the administrator invitation and sign in to your first website](quickstart.md#5-invite-yourself-and-sign-in-to-your-first-website).

## Pause or resume a project

Pause a project in its overview to stop sign-in and revoke its Signstead sessions, pending member invitations, codes, and access tokens.

To resume a paused project:

- A self-managed project can be resumed directly by an instance administrator confirming control and HTTPS configuration (requires recent authentication).
- A project previously verified by an independent owner (TXT and HTTPS probe) must repeat its TXT and HTTPS checks.

Resuming keeps the frozen issuer, members, website grants, and signing keys. Existing relying-party sessions are managed by each website. Permanent retirement retains the host reservation.

## Administrators and project handoff

The instance console manages login domains, activation, pause and retirement, instance administrators, and emergency access. **Administrators** invites an instance administrator by email and enables or disables instance accounts. Keep at least one active instance administrator. See [Reset a console administrator](operations.md#reset-a-console-administrator) for operator recovery.

Leave **Issue initial project admin invitation upon activation** selected to activate the project and issue its first administrator invitation in the same operation. The email defaults to the signed-in instance administrator and can be changed. Copy the link privately, or open it directly when it is for you. A project administrator accepts on the project login host and continues to `https://id.example1.com/admin`.

For an existing active project with zero active administrators, open **Infrastructure & handoff** and issue the first administrator invitation. An instance administrator can also issue an emergency administrator invitation, revoke an outstanding instance-issued invitation, or reset an active project administrator's password. A regular member's password recovery belongs to the project's administrators.

Project administrators manage applications, memberships, groups, grants, secrets, and the project audit log from the project host. They can rename the project, while the login hostname and issuer stay fixed. Keep at least one active project administrator. Promotion and demotion end the affected account's existing Signstead sessions. Demotion also revokes outstanding links issued by that administrator.

## Member invitations and offboarding

Open **Members & invites** at `https://id.example1.com/admin`. Choose **Member** or **Project admin** for an invitation. Enter up to 50 addresses, choose the initial groups and validity (the default is seven days), then copy each link to its recipient. The whole batch is rejected if an address is invalid, appears twice after normalization, belongs to a disabled member, or already has a pending link.

Use the invitation history to revoke or explicitly replace a pending, expired, or revoked link. Resending requires confirming the status shown in the invitation list. Existing members confirm their current password before accepting additional group membership with the same account.

Disabling a member preserves the account, passkeys, group membership, and assignments. It immediately ends Signstead sessions, the member's pending invitations and recovery links, website authorization credentials, and MCP connections, including offline access. Enabling the account restores sign-in and its saved assignments. Websites manage local sessions they have already established.

Member display name and username (`preferred_username`) are both optional. Signstead does not substitute a member UUID for a missing name, OIDC responses include only the profile fields that are set and authorized, and the `(issuer, sub)` identity remains stable.

## Applications

Use **Applications** to register web, native, and MCP / API OAuth clients. The application ID is the OAuth `client_id`. Each client has its own redirect URIs and token authentication method. An enabled OIDC client with an HTTPS Launch URL appears in the member portal for members with direct or group website access. An application can also be authorized for multiple API resources, with scopes and offline access configured for each resource.

## API Resources

Register protected endpoints, scope definitions, and introspection credentials under **API Resources**. Assign each scope to members or groups in the resource card. The card shows authorized applications and member connections. **Add client for this resource** opens the application editor with the resource selected.

Management changes require a password or passkey confirmation when the last authentication is more than ten minutes old. Disabling a client clears its pending authorizations and revokes its Signstead credentials across all resources. Disabling or deleting an API resource affects connections and credentials for that resource. The client registrations and their other resource grants are preserved. Deletion preserves audit history.

Use `/api/project/admin/applications` and `/api/project/admin/resources` for list and create, and append `/{id}` for detail, update, or deletion. PATCH and DELETE require the current `revision`. A stale revision returns `409 application_changed`. Append `/{id}/disconnect` to disconnect a member. For an application, submit the member ID with `kind: "website"` or the grant ID with `kind: "resource"`. Send the active project session ID in `X-Signstead-Delivery-Session` on requests that deliver a link or secret.

Upgrading through migration 0026 retains each OAuth client and resource ID, existing redirect URIs, secret rotations, admissions, and live OAuth credentials. Old resource client management scripts should use the applications endpoint with `resource_grants`, and resource management scripts should use the resources endpoint.

## Passkeys and recovery

### Passkeys and active sessions

Members can open **Account security** from the project portal (`https://id.example1.com`). Console users can open it from the console navigation (`https://admin.example.org`).

Sign in or confirm your identity before adding, renaming, or removing your passkeys. When adding a passkey, you can leave the name blank. Signstead names it based on your authenticator or device and adds a number when the name is already in use. You can rename it later. A passkey belongs to the exact HTTPS sign-in host. The browser can select a passkey directly or use the email entered at that host. Password sign-in remains available. Passkey enrollment needs a secure browser context with the standard WebAuthn JSON APIs.

**Account security** lists your active Signstead sessions for that console or project, marks the current session, and shows when each session was last active and when it expires. You can sign out one session at a time. Ending a project session also invalidates its website authorization codes and access tokens.

Confirm your identity with your password or a passkey before changing your password if your sign-in is no longer recent. A password change signs out all sessions for that account and cancels its pending password recovery link. In a project it also clears pending authorization tied to the account and ends MCP connections, including offline access. Your enrolled passkeys and access assignments remain available. Websites manage their own sessions.

### Member account recovery

In **Members & invites**, open **Recover account** for the member after verifying their identity, and send the 30-minute recovery link privately.

A link becomes invalid immediately if its issuer is disabled or loses the administrator role. Use your own **Account security** page to change your password.

A regular reset signs out existing Signstead sessions and preserves passkeys. Select **Revoke existing passkeys and sessions now** for a lost or compromised authenticator, and finish the reset before enrolling a new authenticator. For console administrator recovery, see [Reset a console administrator](operations.md#reset-a-console-administrator).
