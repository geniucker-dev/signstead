# Administration

[Home](../README.md) · English · [简体中文](administration.zh-CN.md)

Use the instance console for project infrastructure and emergency access. Use `/admin` on a project’s login domain for its members, applications, permissions, and audit log.

## Custom login domains

| Who controls DNS and HTTPS? | Activation |
| --- | --- |
| Your instance team | Enter the hostname in the instance console and confirm control and HTTPS configuration. Activate directly. |
| An independent domain owner | Reserve the hostname, verify a DNS TXT record, then confirm that HTTPS reaches Signstead. |

For an externally owned domain, set `SIGNSTEAD_DOMAIN_DNS` in `.env` to the `IP:TCP_PORT` of a trusted recursive resolver reachable from Signstead. Use brackets for IPv6. Keep the external hostname out of `SIGNSTEAD_PROJECT_HOSTS` and recreate Signstead with your usual Compose configuration after editing `.env`.

1. Create a project draft in the instance console and reserve the exact hostname. The reservation lasts 24 hours. Release the reservation first if you need to change the hostname.
2. Under **Infrastructure & handoff**, copy the displayed TXT record details. Ask the DNS owner to publish the record, such as `_signstead.id.example1.com`, and point the login hostname at your HTTPS ingress.
3. Once the record resolves, select **Verify DNS TXT** in the project overview. Replacing the challenge invalidates the previous value.
4. [Configure the Caddy site](quickstart.md#2-configure-caddy-and-check-health) for the exact hostname. After TXT verification, check the public HTTPS route using normal certificate validation.

   ```sh
   curl --silent --show-error --fail --proto '=https' --max-time 5 \
     -w '\n%{http_code}\n' 'https://id.example1.com/.well-known/signstead-domain-verify'
   ```

5. Check for HTTP 200, then submit the response’s probe value in the instance console to activate the project. Remove the TXT record after activation.

## Pause, resume, or retire a project

Pause the project from its overview to block sign-in immediately. Signstead revokes the project’s sessions, pending invitations, authorization codes, opaque access tokens, MCP connections (including refresh tokens), and active personal access tokens. Opaque personal access tokens stop working immediately, and revoked JWT personal access tokens lose their JWKS keys immediately (subject to resource JWKS caching). Previously issued signed OIDC ID tokens and OAuth JWT resource access tokens can still pass cryptographic verification at relying parties and resources until their `exp`, up to five minutes after issuance. Websites control any local sessions they have already established.

- To resume a self-managed domain, confirm control and HTTPS configuration again in the instance console.
- To resume a domain verified by its external owner, repeat TXT verification and the HTTPS probe.
- To close a project permanently, retire it. Its login hostname stays reserved to prevent reassignment.

Resuming uses the same issuer, directory, assignments, and signing keys. Members sign in again, reconnect their MCP clients, and recreate any needed personal access tokens.

## Administrators and project handoff

| Role | Responsibilities |
| --- | --- |
| Instance administrator | Manage domains, project lifecycle and console accounts. Invite project administrators and recover administrator access in an emergency. |
| Project administrator | Manage the project name, directory, applications, API resources, credentials, permissions, and audit log from the project login domain. |

- During activation, leave **Issue initial project admin invitation upon activation** selected. Change the recipient if someone else will run the project. Open the link yourself or share it privately. The recipient sets a password on the project login domain and continues to `/admin`.
- For an active project with no active administrator, issue the first invitation under **Infrastructure & handoff**. Use the same area to issue an emergency administrator invitation, revoke an instance-issued invitation, or issue a password recovery link for an active project administrator.
- Keep at least one active administrator in each console or project with administrators. A role change signs the affected member out. Removing the administrator role also revokes outstanding links they issued.

> [!NOTE]
> Sensitive changes require a password or passkey confirmation if more than ten minutes have passed since you last authenticated.

For instance console lockout, see [Reset a console administrator](operations.md#reset-a-console-administrator).

## Members and groups

1. In **Members & invites**, enter up to 50 email addresses, choose **Member** or **Project admin**, and select any initial groups. Invitations expire after seven days by default.
2. Share each link privately. Use the invitation history to revoke a pending link or replace one when resending. Existing members confirm their password to accept additional groups with the same account.
3. Use **Groups** to give several members the same application assignments or resource scopes. A member can also receive access directly.

Display name and username (`preferred_username`) are optional. OIDC returns populated profile fields when the relevant scope is granted. An empty display name stays absent from the response.

Disable an account to end its Signstead sessions, cancel pending invites and recovery links, and revoke website authorization credentials, MCP connections, and active personal access tokens. Re-enabling the account restores sign-in and its saved assignments. Websites manage their own local sessions.

## Applications and API resources

| Manage in | What it represents | What you configure |
| --- | --- | --- |
| **Applications** | A web app, native or CLI app, or MCP/API client | `client_id`, callbacks, token authentication, website assignments, and the scopes the client can request for each API resource. |
| **API Resources** | A protected API or MCP endpoint | Resource URI, scope definitions, access token format (opaque introspection with a KEK-encrypted revealable secret, or signed RS256 `at+jwt` with optional email claim), Dynamic Client Registration (RFC 7591 and dynamic offline access), personal access tokens, and the scopes granted to each member or group. |

For a website, assign the application to members or groups. An enabled application with a Launch URL appears in their portal. For an API, authorize the client for the resource and give its members or groups the scopes they need. The operation must be within both grants.

Disabling or deleting a client revokes its Signstead access across its resources. Disabling or deleting a resource revokes active connections and active personal access tokens for that resource (removing JWT personal token keys from JWKS immediately, subject to resource JWKS caching). Its clients can still use their other resources. Audit history survives deletion.

## Passkeys and account recovery

### Passkeys and active sessions

Open **Account security** from the member portal or instance console. Choose **Add passkey**. Leave the name blank to use a name based on your authenticator or device. You can rename it later. The passkey’s RP ID is the login hostname.

In the same screen, review active sessions and sign them out individually. Ending a project session also invalidates its website codes and access tokens. Changing your password ends all your Signstead sessions, cancels pending password recovery, disconnects project MCP clients (including offline access), and revokes your active personal access tokens. Enrolled passkeys remain usable.

### Member account recovery

1. Verify the member’s identity, then select **Recover account** in **Members & invites**. Send the single-use link privately. It expires in 30 minutes.
2. For a routine reset, keep the member’s passkeys; existing sessions, connected apps, and active personal access tokens are revoked when the member finishes resetting their password. For a lost or compromised authenticator, select **Revoke existing passkeys and sessions now** before issuing the link to revoke sessions, passkeys, connected apps, and active personal access tokens immediately.
3. Have the member set a new password. If you revoked their passkeys, have them enroll a new one after recovery.

An outstanding recovery link expires immediately if the issuing administrator is disabled or loses the role.
