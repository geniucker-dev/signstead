# Administration

[Home](../README.md) · English · [简体中文](administration.zh-CN.md)

## Custom login domains

Make sure the custom hostname is not listed in `SIGNSTEAD_PROJECT_HOSTS` (other pre-reserved hostnames can remain in that list), and configure `SIGNSTEAD_DOMAIN_DNS` in `.env` with the `IP:TCP_PORT` (use brackets for IPv6) of a trusted recursive resolver reachable from Signstead. If you edit `.env`, recreate the Signstead container using the same Compose files as your current deployment (including any KEK override file if adopted); see [Configure `.env` and generate secrets](quickstart.md#1-configure-env-and-generate-secrets).

For a custom login host, create a draft with the full DNS name or delegate the draft to a project administrator who can propose it. A candidate alone does not reserve the name; an instance administrator reserves the proposed name for 24 hours and can release a draft reservation to change its candidate.

1. While verification is pending, an instance or delegated project administrator copies the record name, type, and value from the project overview. For `id.example1.com`, the TXT record name is `_signstead.id.example1.com`.
2. Relay the record details to the person who manages the external DNS zone so the DNS administrator publishes the generated TXT record and points the exact login host at the instance ingress using the A, AAAA, or CNAME record agreed with the instance administrator.
   - The instance administrator can replace the challenge to invalidate the old value. An older challenge that has no displayed value can also be replaced here.
3. Once the TXT record is publicly resolvable, notify the instance administrator to click **Verify DNS TXT** in the project overview and confirm domain ownership.
4. Ensure the exact HTTPS site is configured in Caddy (see [Check container health and configure Caddy](quickstart.md#2-check-container-health-and-configure-caddy); Caddy can be prepared ahead of time, and Signstead provides the probe value after TXT verification succeeds). Confirm the probe through the public route with normal certificate validation:

   ```sh
   curl --silent --show-error --fail --proto '=https' --connect-timeout 3 --max-time 5 --max-filesize 256 -w '\n%{http_code}\n' 'https://id.example1.com/.well-known/signstead-domain-verify'
   ```

5. Confirm HTTP 200, copy the probe value, and have the instance administrator submit it in the console to activate the issuer.
6. Remove the TXT record after activation.

Signstead currently matches the incoming `Host` header verbatim. Standard sites do not need extra proxy configuration, but if a client or proxy sends an uppercase hostname or `:443` and receives `404`, pin the lowercase hostname without a port for that site's HTTP upstream.

If you are following the initial setup, continue to [Invite yourself and sign in to your first website](quickstart.md#5-invite-yourself-and-sign-in-to-your-first-website).

## Pause or resume a project

Pause a project in its overview to stop sign-in and revoke its Signstead sessions, pending member invitations, codes, and access tokens.

To resume, start a fresh review and repeat its ownership and HTTPS checks:

- A previously preconfigured host removed from `SIGNSTEAD_PROJECT_HOSTS` now requires TXT verification.
- A host previously verified by TXT keeps that requirement.

Resuming keeps the frozen issuer, members, website grants, and signing keys. Existing relying-party sessions are managed by each website. Permanent retirement retains the host reservation.

## Administrators and delegation

From **Administrators**, an instance administrator can invite another instance administrator or delegate one or more projects that have not been retired to a console account. Existing console accounts sign in and confirm their password before accepting.

If instance administrators lose access, see [Reset a console administrator](operations.md#reset-a-console-administrator).

## Member invitations and offboarding

Open **Members & invites** in an active project. Enter up to 50 addresses, choose the initial groups and validity (the default is seven days), then copy each link to its recipient. The whole batch is rejected if an address is invalid, appears twice after normalization, belongs to a disabled member, or already has a pending link.

Use the invitation history to revoke or explicitly replace a pending, expired, or revoked link. Resending requires confirming the status shown in the invitation list. Existing members confirm their current password before accepting additional group membership with the same account.

Disabling a member preserves the account, passkeys, group membership, and assignments. It immediately ends Signstead sessions, the member's pending invitations and recovery links, website authorization credentials, and MCP connections, including offline access. Enabling the account restores sign-in and its saved assignments. Websites manage local sessions they have already established.

## Passkeys and recovery

### Passkeys and active sessions

Members can open **Account security** from the project portal (`https://id.example1.com`). Console users can open it from the console navigation (`https://admin.example.org`).

Sign in or confirm your identity before adding, naming, or removing your passkeys. A passkey belongs to the exact HTTPS sign-in host. The browser can select a passkey directly or use the email entered at that host. Password sign-in remains available. Passkey enrollment needs a secure browser context with the standard WebAuthn JSON APIs.

**Account security** lists your active Signstead sessions for that console or project, marks the current session, and shows when each session was last active and when it expires. You can sign out one session at a time. Ending a project session also invalidates its website authorization codes and access tokens.

Confirm your identity with your password or a passkey before changing your password if your sign-in is no longer recent. A password change signs out all sessions for that account and cancels its pending password recovery link. In a project it also clears pending authorization tied to the account and ends MCP connections, including offline access. Your enrolled passkeys and access assignments remain available. Websites manage their own sessions.

### Member account recovery

In **Members & invites**, open **Recover account** for the member after verifying their identity, and send the 30-minute recovery link privately.

A link expires immediately if its issuer loses access to the project, is disabled, or enters compromise recovery. Migration 0008 discards older pending member links without an issuer; reissue any affected links after checking the member's identity.

A regular reset signs out existing Signstead sessions and preserves passkeys. Select **Revoke existing passkeys and sessions now** for a lost or compromised authenticator, and finish the reset before enrolling a new authenticator. For console administrator recovery, see [Reset a console administrator](operations.md#reset-a-console-administrator).
