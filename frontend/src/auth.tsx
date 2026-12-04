import { I18nProvider, preloadInitialLocale, useI18n } from './i18n/context';
import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { McpConnections, type McpConnection } from './mcp';
import {
  PersonalTokensSection, type IssuedPersonalToken, type MemberPersonalToken, type PersonalTokenResource,
} from './personal_tokens';
import type { Consent } from './mcp_consent';
import type { InitialSecurity, Security } from './account_security';
import { ConsentTrust, Monogram } from './consent-trust';
import { ConfirmPasskey, hasPasskeySupport, PasskeyLogin } from './passkeys';
import { preloadPendingAuthorization, usePendingAuthorization } from './pending-authorization';
import {
  api,
  ApiError,
  Callout,
  EmptyState,
  Field,
  Form,
  Icon,
  init,
  MemberIdentityHeader,
  MemberProfileFields,

  PasswordField,
  ReauthCancelledError,
  Topbar,

  useLinkToken,
  useStepUpReauth,
} from './shared';

const base = '/api/project';
const adminPage = location.pathname === '/admin';
const consentPage = location.pathname === '/consent';
preloadInitialLocale();
const csrf = init(base + '/csrf');
void csrf.catch(() => {});
const workspace = adminPage ? api<import('./project_admin').Details>(base + '/admin/workspace') : undefined;
void workspace?.catch(() => {});
const loadAdmin = () => import('./project_admin');
const loadConsent = () => import('./mcp_consent');
const loadSecurity = () => import('./account_security');
if (adminPage) void loadAdmin().catch(() => {});
if (consentPage) void loadConsent().catch(() => {});
const ProjectAdmin = lazy(loadAdmin);
const McpConsent = lazy(loadConsent);
const AccountSecurity = lazy(loadSecurity);
const StepUpReauthDialog = lazy(() => import('./reauth').then(module => ({ default: module.StepUpReauthDialog })));
const invite = location.pathname === '/invite';
const recovery = location.pathname === '/recover';
const securityPage = location.pathname === '/account/security';
const account = location.pathname === '/account' || securityPage;
const initialAccount = location.pathname === '/account' ? api<Account>(base + '/account') : undefined;
const initialSecurity = securityPage ? api<Security>(base + '/passkeys') : undefined;
void initialAccount?.catch(() => {});
void initialSecurity?.catch(() => {});
if (securityPage) void loadSecurity().catch(() => {});
const params = new URLSearchParams(location.search);
const transaction = params.get('transaction');
const problem = params.get('problem');
const nextAdmin = !transaction && params.get('next') === '/admin';
const authorizationPath =
  location.pathname === '/login' && transaction && !problem
    ? base + '/authorization?transaction=' + encodeURIComponent(transaction)
    : undefined;
const consentPath = consentPage
  ? base + '/mcp/consent?transaction=' + encodeURIComponent(transaction ?? '')
  : undefined;
const initialAuthorization = preloadPendingAuthorization<Authorization>(authorizationPath);
const initialConsent = preloadPendingAuthorization<Consent>(consentPath);

type Authorization = { email?: string; client: string; project: string } & (
  | { status: 'login' | 'denied' }
  | { status: 'ready' | 'consent_required'; review: string; scopes: string[]; callback: string }
);
type Profile = { display_name: string | null; username: string | null; revision: string };
type Account = {
  id: string;
  email: string;
  role: 'member' | 'admin';
  project: string;
  current_session_id: string;
  profile: Profile;
  apps: { id: string; name: string; launch_url: string; kind: 'website' | 'resource' }[];
  connections: McpConnection[];
  personal_token_resources?: PersonalTokenResource[];
  personal_tokens?: MemberPersonalToken[];
};

function safeHost(uri: string): string {
  try {
    return new URL(uri).host;
  } catch {
    return uri;
  }
}

function Auth() {
  const { formatError, formatRich, t } = useI18n();
  const token = useLinkToken();
  const [project, setProject] = useState('');
  const [pageReady, setReady] = useState(!account && !invite && !recovery);
  const [pageError, setError] = useState<unknown>();
  const [revokedPasskeys, setRevokedPasskeys] = useState(false);
  const [existingInviteMember, setExistingInviteMember] = useState(false);
  const [inviteRole, setInviteRole] = useState<'member' | 'admin'>('member');
  const [inviteGroups, setInviteGroups] = useState<string[]>([]);
  const [email, setEmail] = useState('');
  const pending = usePendingAuthorization(authorizationPath, initialAuthorization);
  const authorization = pending.request;
  const ready = authorizationPath ? Boolean(authorization) : pageReady;
  const error = authorizationPath ? pending.error : pageError;

  const [member, setMember] = useState<Account>();
  const reauth = useStepUpReauth(member?.current_session_id);
  const memberRef = useRef(member);
  memberRef.current = member;
  const [security, setSecurity] = useState<InitialSecurity>();
  const [accountChanged, setAccountChanged] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [profileChanged, setProfileChanged] = useState<unknown>();
  const [profileSaved, setProfileSaved] = useState<{ account: string; revision: string }>();
  const [profileDisplayName, setProfileDisplayName] = useState('');
  const [profileUsername, setProfileUsername] = useState('');
  const memberVersion = useRef(0);
  const disconnectLock = useRef(false);

  // Keep controlled profile inputs synced when account or server revision updates
  useEffect(() => {
    if (!member) return;
    setProfileDisplayName(member.profile.display_name ?? '');
    setProfileUsername(member.profile.username ?? '');
  }, [member?.id, member?.profile.revision]);

  async function readMember(expected?: string, request = api<Account>(base + '/account')) {
    const version = ++memberVersion.current;
    try {
      const snapshot = await request;
      if (version !== memberVersion.current) return;
      if (expected && snapshot.id !== expected) setAccountChanged(true);
      setMember(snapshot);
    } catch (err) {
      if (version !== memberVersion.current) return;
      if (err instanceof ApiError && err.status === 401) {
        setMember(undefined);
        location.replace('/login');
        return;
      }
      setError(err);
    }
  }

  async function saveProfile(acc: Account) {
    setProfileChanged(undefined);
    setProfileSaved(undefined);
    try {
      const updated = await api<Profile>(base + '/profile', {
        display_name: profileDisplayName,
        username: profileUsername,
        explicit_profile_fields: true,
        account_id: acc.id,
        revision: acc.profile.revision,
      });
      setProfileSaved({ account: acc.id, revision: updated.revision });
    } catch (err) {
      if (
        !(err instanceof ApiError) ||
        !['profile_account_changed', 'profile_changed', 'authentication_required'].includes(err.message)
      ) {
        throw err;
      }
      setProfileChanged(err);
    }
    await readMember();
  }

  async function disconnectMember(accountId: string, connection: McpConnection) {
    if (disconnectLock.current) return;
    disconnectLock.current = true;
    setDisconnecting(true);
    setAccountChanged(false);
    setError(undefined);
    const version = ++memberVersion.current;
    try {
      const endpoint = connection.kind === 'website' ? '/authorization/disconnect' : '/mcp/connections';
      await api(base + endpoint, { id: connection.id, account_id: accountId });
      if (version === memberVersion.current) await readMember(accountId);
    } catch (err) {
      if (version !== memberVersion.current) return;
      if (err instanceof ApiError && ['mcp_account_changed', 'authorization_account_changed'].includes(err.message)) {
        setAccountChanged(true);
        setMember(undefined);
        await readMember(accountId);
      } else if (err instanceof ApiError && err.message === 'recent_login_required') {
        setConfirmDisconnect(true);
      } else if (err instanceof ApiError && err.status === 401) {
        setMember(undefined);
        location.replace('/login');
      } else {
        throw err;
      }
    } finally {
      disconnectLock.current = false;
      setDisconnecting(false);
    }
  }

  async function mutatePersonalToken<T>(acc: Account, endpoint: string, body: object, expectedStatus: number, isStillOpen?: () => boolean) {
    setAccountChanged(false);
    const isCurrentAccount = () => memberRef.current?.id === acc.id &&
      memberRef.current?.current_session_id === acc.current_session_id;
    try {
      const result = await reauth.withReauth(async ({ sessionId, isCurrent }) => {
        const response = await api<T>(base + endpoint, { ...body, account_id: acc.id }, {
          isCurrent, expectedStatus, deliverySession: sessionId,
        });
        if (!isCurrent()) throw new ReauthCancelledError();
        return response;
      }, { sessionId: acc.current_session_id, isValid: () => isCurrentAccount() && (isStillOpen?.() ?? true) });
      void readMember(acc.id);
      return result;
    } catch (err) {
      if (err instanceof ApiError &&
          ['mcp_account_changed', 'passkey_account_changed', 'authorization_account_changed'].includes(err.message)) {
        if (isCurrentAccount()) {
          setAccountChanged(true);
          setMember(undefined);
          await readMember(acc.id);
        }
        throw new ReauthCancelledError();
      }
      if (err instanceof ApiError && err.status === 409 && isCurrentAccount()) {
        if (err.message === 'security_session_changed') {
          await readMember(acc.id);
        } else if (['personal_tokens_disabled', 'personal_token_disclosure_changed'].includes(err.message)) {
          void readMember(acc.id);
        }
      }
      throw err;
    }
  }

  async function revokePersonalToken(acc: Account, id: string) {
    try {
      await mutatePersonalToken<void>(acc, '/personal-tokens/revoke', { id }, 204);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) throw err;
    }
  }

  async function handleSignOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await api(base + '/logout', {});
      location.assign('/login');
    } catch (err) {
      setError(err);
      setSigningOut(false);
    }
  }

  useEffect(() => {
    let current = true;
    void csrf.then(name => {
      if (current) setProject(name);
    }).catch(err => {
      if (current && !account && !authorizationPath && !invite && !recovery) setError(err);
    });
    return () => { current = false; };
  }, []);

  useEffect(() => {
    if (!account && !invite && !recovery) return;
    let current = true;
    setError(undefined);
    if (invite || recovery) setReady(false);
    void (async () => {
      if (invite) {
        const {
          email: invitedEmail,
          groups,
          existing, role,
        } = await api<{ email: string; groups: string[]; existing: boolean; role: 'member' | 'admin' }>(base + '/invite', {
          token,
        });
        if (!current) return;
        setEmail(invitedEmail);
        setInviteGroups(groups);
        setInviteRole(role);
        setExistingInviteMember(existing);
      }
      if (recovery) {
        const result = await api<{ email: string; revoke_passkeys: boolean }>(
          base + '/recover',
          { token },
        );
        if (!current) return;
        setEmail(result.email);
        setRevokedPasskeys(result.revoke_passkeys);
      }
      if (initialAccount) await readMember(undefined, initialAccount);
      if (initialSecurity) {
        try {
          const snapshot = await initialSecurity;
          if (current) setSecurity({ snapshot });
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) throw err;
          // Preserve the account navigation if the security read fails independently.
          const account = await api<Account>(base + '/account');
          if (current) {
            setMember(account);
            setSecurity({ error: err });
          }
        }
      }
      if (!current) return;
      setReady(true);
    })().catch(err => {
      if (!current) return;
      if (securityPage && err instanceof ApiError && err.status === 401) location.replace('/login');
      else setError(err);
    });
    return () => {
      current = false;
      memberVersion.current++;
    };
  }, [token]);

  const complete = (result?: { review?: string; location?: string }) => {
    if (!authorizationPath || !transaction) location.assign(nextAdmin && result?.location !== '/account' ? '/admin' : '/account');
    else if (result?.review) {
      location.assign(
        '/oauth/continue?' + new URLSearchParams({ transaction, review: result.review }),
      );
    } else pending.refresh();
  };

  const projectName = authorization?.project || member?.project || project;
  const failed = Boolean(problem) || pending.failed;
  const denied = authorization?.status === 'denied';

  // ======================== MEMBER PORTAL & SECURITY (/account, /account/security) ========================
  if (account) {
    const role = security && 'snapshot' in security ? security.snapshot.role : member?.role;
    const isAdmin = role === 'admin';
    const fromAdmin = isAdmin && params.get('from') === 'admin';
    return (
      <>
        <Topbar projectName={projectName || undefined} rightSlot={isAdmin && (
          <a className="btn btn-primary btn-sm" href="/admin">{t('manageProject')}</a>
        )} />
        <main className={securityPage ? 'portal-stage' : 'portal-stage portal-account'}>
          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {formatError(error)}
            </Callout>
          )}

          {!ready && !error && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">{t('loading')}</div>
            </div>
          )}

          {security && securityPage && (
            <>
              <div>
                <a href={fromAdmin ? '/admin' : '/account'} className="btn btn-ghost btn-sm">
                  ← {t(fromAdmin ? 'manageProject' : 'backToYourAccount')}
                </a>
              </div>
              <Suspense fallback={<Loading />}>
                <AccountSecurity base={base} initial={security} />
              </Suspense>
            </>
          )}

          {member && !securityPage && (
            <>
              {/* 1. Member Identity Header */}
              <MemberIdentityHeader
                email={member.email}
                displayName={member.profile.display_name}
                username={member.profile.username}
                securityHref="/account/security"
                onSignOut={() => void handleSignOut()}
                signingOut={signingOut}
              />

              {/* 2. Your Applications */}
              <section className="card">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2>{t('yourApplications')}</h2>
                    <p className="card-description">
                      {t('launchApplicationsAssignedToYourAccount')}
                    </p>
                  </div>
                </div>
                <div className="card-body">
                  {member.apps.length > 0 ? (
                    <div className="app-grid">
                      {member.apps.map(app => (
                        <a className="app-tile" key={app.kind + app.id} href={app.launch_url}>
                          <Monogram name={app.name} />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <strong style={{ display: 'block', fontSize: 'var(--text-body)' }}>
                              {app.name}
                            </strong>
                            <span
                              className="field-help mono truncate"
                              style={{ display: 'block', fontSize: 'var(--text-sm)' }}
                            >
                              {safeHost(app.launch_url)}
                            </span>
                          </div>
                          <Icon name="external" size={16} />
                        </a>
                      ))}
                    </div>
                  ) : (
                    <EmptyState
                      icon="apps"
                      title={t('noApplicationShortcutsAvailable')}
                    />
                  )}
                </div>
              </section>

              {/* 3. Optional Profile Card */}
              <section className="card">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2>{t('profile')}</h2>
                    <p className="card-description">
                      {t('sharedProfileInformation')}
                    </p>
                  </div>
                </div>
                <div className="card-body">
                  {Boolean(profileChanged) && (
                    <Callout tone="danger" role="alert">
                      {formatError(profileChanged)}
                    </Callout>
                  )}

                  {profileSaved?.account === member.id &&
                    profileSaved.revision === member.profile.revision && (
                      <Callout tone="success" role="status">
                        {t('profileSaved')}
                      </Callout>
                    )}

                  <Form
                    key={member.id + '/' + member.profile.revision}
                    submit={t('saveProfile')}
                    action={() => saveProfile(member)}
                  >
                    <MemberProfileFields
                      displayName={profileDisplayName}
                      username={profileUsername}
                      onDisplayNameChange={setProfileDisplayName}
                      onUsernameChange={setProfileUsername}
                    />
                  </Form>
                </div>
              </section>

              {confirmDisconnect && (
                <section className="surface-inset">
                  <strong>{t('confirmYourIdentityToDisconnectAnApplication')}</strong>
                  <Form submit={t('confirmPassword')} action={async fields => {
                    await api(base + '/reauthenticate', { password: fields.password });
                    setConfirmDisconnect(false);
                  }}>
                    <PasswordField name="password" label={t('currentPassword')} autoComplete="current-password" />
                  </Form>
                  {hasPasskeySupport() && <ConfirmPasskey base={base} done={() => setConfirmDisconnect(false)} />}
                </section>
              )}

              {accountChanged && (
                <Callout tone="warning" role="status">
                  {t('error.authorization_account_changed')}
                </Callout>
              )}
              {member.connections.length > 0 && (
                <McpConnections
                  key={member.id}
                  connections={member.connections}
                  disabled={disconnecting}
                  disconnect={connection => disconnectMember(member.id, connection)}
                />
              )}
              {((member.personal_token_resources?.length ?? 0) > 0 || (member.personal_tokens?.length ?? 0) > 0) && (
                <PersonalTokensSection key={`${member.id}/${member.current_session_id}`} email={member.email}
                  resources={member.personal_token_resources ?? []} tokens={member.personal_tokens ?? []}
                  createToken={(request, isStillOpen) =>
                    mutatePersonalToken<IssuedPersonalToken>(member, '/personal-tokens', request, 200, isStillOpen)}
                  revokeToken={id => revokePersonalToken(member, id)} />
              )}
            </>
          )}
          {!securityPage && reauth.open && <Suspense fallback={null}>
            <StepUpReauthDialog key={reauth.generation} open={reauth.open} base={base} sessionId={reauth.sessionId}
              canSubmit={() => reauth.isActive(reauth.generation)}
              onDone={() => reauth.complete(reauth.generation)} onCancel={() => reauth.cancel(reauth.generation)} />
          </Suspense>}
        </main>
      </>
    );
  }

  // ======================== AUTH STAGE (/login, /invite, /recover) ========================
  const authHeading = failed
    ? t('applicationSignInUnavailable')
    : denied
      ? t('applicationAccessRequired')
      : invite
        ? projectName
          ? t('joinProject', { project: projectName })
          : t('joinThisProject')
        : recovery
          ? t('resetYourPassword')
          : authorization?.status === 'consent_required'
            ? t('authorizeApplication', { application: authorization.client })
            : authorization?.status === 'ready'
            ? t('continueToApplication', { application: authorization.client })
            : authorization?.status === 'login'
              ? t('signInToApplication', { application: authorization.client })
              : t('signIn');

  return (
    <>
      <Topbar auth projectName={projectName || undefined} />
      <main className="auth-stage">
        <section className={authorization?.status === 'consent_required' ? 'auth-card auth-card-consent' : 'auth-card'}>
          <div className="auth-header">
            <h1>{authHeading}</h1>
            {authorization?.status === 'login' && !failed && (
              <p className="card-description">
                {projectName ? t('signInWithYourProjectAccountToContinueToApplication2', { project: projectName, application: authorization.client }) : t('signInWithYourProjectAccountToContinueToApplication', { application: authorization.client })}
              </p>
            )}
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {formatError(error)}
            </Callout>
          )}

          {problem && (
            <Callout tone="danger" role="alert">
              {problem === 'invalid-request'
                ? t('thisApplicationSignInRequestIsInvalidReturnToThe')
                : t('thisApplicationSignInRequestExpiredOrWasAlreadyUsed')}
            </Callout>
          )}

          {failed && (
            <a className="btn btn-secondary btn-full" href="/account">
              {t('goToYourAccount')}
            </a>
          )}

          {((!ready && !error && !failed) || pending.checking) && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">
                {authorizationPath
                  ? t('checkingSignIn')
                  : t('loading')}
              </div>
            </div>
          )}

          {Boolean(pending.error) && !pending.failed && (
            <button type="button" className="btn btn-secondary btn-full" onClick={pending.refresh}>
              <Icon name="refresh" size={16} />
              {t('retrySignInCheck')}
            </button>
          )}

          {/* ---------- MEMBER INVITE (/invite) ---------- */}
          {ready && invite && (
            <>
              <div className="surface-inset">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span className="kv-label">{t('invitedEmail')}</span>
                    <strong className="kv-value">{email}</strong>
                  </div>
                  {inviteGroups.length > 0 && (
                    <div className="kv-item">
                      <span className="kv-label">{t('initialGroups')}</span>
                      <div className="tag-list">
                        {inviteGroups.map(g => (
                          <span className="tag" key={g}>
                            {g}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {inviteRole === 'admin' && (
                <div className="form-stack">
                  <div className="item-row-title">
                    <span className="tag">{t('projectAdminRole')}</span>
                  </div>
                  <p className="field-help">{t('projectAdminInviteExplanation')}</p>
                </div>
              )}
              {existingInviteMember && (
                <Callout tone="info" title={t('useYourExistingAccount')}>
                  {t('confirmYourCurrentPasswordToAcceptWithYourExistingProject')}
                </Callout>
              )}

              <Form
                fullWidth
                submit={t('acceptInvitation')}
                action={async fields => {
                  if (!existingInviteMember && fields.password !== fields.confirm_password) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await api(base + '/invite/accept', {
                    password: fields.password,
                    token,
                    existing: existingInviteMember,
                  });
                  location.assign(inviteRole === 'admin' ? '/admin' : '/account');
                }}
              >
                <PasswordField
                  name="password"
                  label={
                    existingInviteMember
                      ? t('currentPassword')
                      : t('newPassword')
                  }
                  autoComplete={existingInviteMember ? 'current-password' : 'new-password'}
                  minLength={existingInviteMember ? undefined : 12}
                  showMinLengthHint={!existingInviteMember}
                />
                {!existingInviteMember && (
                  <PasswordField
                    name="confirm_password"
                    label={t('confirmPassword')}
                    autoComplete="new-password"
                    minLength={12}
                  />
                )}
              </Form>

              {!existingInviteMember && (
                <p className="field-help" style={{ textAlign: 'center' }}>
                  {t('youWillSignInWithYourEmailAddressYouCan')}
                </p>
              )}
            </>
          )}

          {/* ---------- MEMBER PASSWORD RECOVERY (/recover) ---------- */}
          {ready && recovery && (
            <>
              <div className="surface-inset">
                <div className="kv-item">
                  <span className="kv-label">{t('account')}</span>
                  <strong className="kv-value">{email}</strong>
                </div>
              </div>

              <Callout
                tone={revokedPasskeys ? 'warning' : 'info'}
                title={
                  revokedPasskeys
                    ? t('passkeysAndSessionsWereRevoked')
                    : t('passkeysRemainRegistered')
                }
              >
                {revokedPasskeys
                  ? t('existingSessionsAndPasskeysAreRevokedYouCanAddA')
                  : t('resettingYourPasswordSignsOutExistingSessionsAndKeepsRegistered')}
              </Callout>

              <Form
                fullWidth
                submit={t('resetPassword')}
                action={async fields => {
                  if (fields.password !== fields.confirm_password) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await api(base + '/recover/finish', { token, password: fields.password });
                  location.assign('/account');
                }}
              >
                <PasswordField
                  name="password"
                  label={t('newPassword')}
                  autoComplete="new-password"
                  minLength={12}
                  showMinLengthHint
                />
                <PasswordField
                  name="confirm_password"
                  label={t('confirmNewPassword')}
                  autoComplete="new-password"
                  minLength={12}
                />
              </Form>
            </>
          )}

          {/* ---------- MEMBER SIGN-IN (STANDALONE OR OIDC LOGIN) ---------- */}
          {ready &&
            !invite &&
            !recovery &&
            !failed &&
            (!authorization || authorization.status === 'login') && (
              <>
                <PasskeyLogin
                  base={base}
                  disabled={pending.blocked}
                  canSubmit={pending.canSubmit}
                  done={complete}
                  websiteTransaction={authorizationPath ? (transaction ?? undefined) : undefined}
                />
                {hasPasskeySupport() && (
                  <div className="or-divider">
                    <span>{t('orSignInWithPassword')}</span>
                  </div>
                )}
                <Form
                  fullWidth
                  disabled={pending.blocked}
                  submit={t('signIn')}
                  action={async fields => {
                    if (!pending.canSubmit()) return;
                    const result = await api<{ review?: string; location?: string } | undefined>(
                      base + '/login',
                      authorizationPath ? { ...fields, website_transaction: transaction } : nextAdmin ? { ...fields, next: '/admin' } : fields,
                      { isCurrent: pending.canSubmit },
                    );
                    complete(result);
                  }}
                >
                  <Field
                    name="email"
                    type="email"
                    label={t('email')}
                    autocomplete="username"
                    placeholder="alex@example.org"
                  />
                  <PasswordField
                    name="password"
                    label={t('password')}
                    autoComplete="current-password"
                  />
                </Form>
              </>
            )}

          {/* ---------- OIDC AUTHORIZATION STATES (READY / DENIED / RETURN) ---------- */}
          {ready && !failed && authorization && (
            <div className="btn-stack">
              {denied && (
                <Callout
                  tone="warning"
                  role="alert"
                  title={t('accessNotAssigned')}
                >
                  {formatRich('websiteAccessNotAssigned', {
                    account: <strong>{authorization.email}</strong>,
                    application: <strong>{authorization.client}</strong>,
                  })}
                </Callout>
              )}

              {authorization.status === 'consent_required' && (
                <>
                  <ConsentTrust client={authorization.client}
                    target={projectName || location.hostname} targetLabel={t('project')}
                    callback={authorization.callback} email={authorization.email} />
                  <div className="consent-scopes">
                    <h2>{t('requestedInformation')}</h2>
                    <ul className="scope-list">
                      {authorization.scopes.map(scope => (
                        <li className="scope-item" key={scope}>
                          {scope === 'profile' ? t('profileNameAndUsername')
                            : scope === 'email' ? t('emailAddress')
                              : t('accountIdentifier')}
                        </li>
                      ))}
                    </ul>
                  </div>
                  <Form className="form-stack consent-actions" disabled={pending.blocked}
                    submit={t('allow')}
                    extraActions={<button className="btn btn-ghost-danger" name="deny" value="yes" type="submit" disabled={pending.blocked}>{t('deny')}</button>}
                    action={async fields => {
                      if (!pending.canSubmit()) return;
                      try {
                        const { location: destination } = await api<{ location: string }>(base + '/authorization/decision', {
                          transaction, review: authorization.review, decision: fields.deny ? 'deny' : 'approve',
                        }, { isCurrent: pending.canSubmit });
                        location.assign(destination);
                      } catch (err) {
                        if (err instanceof ApiError && err.message === 'invalid_authorization') pending.fail(err);
                        else throw err;
                      }
                    }} />
                </>
              )}

              {authorization.status === 'ready' && (
                <>
                  <div className="surface-inset">
                    <div className="kv-grid">
                      <div className="kv-item">
                        <span className="kv-label">{t('signedInAccount')}</span>
                        <strong className="kv-value">{authorization.email}</strong>
                      </div>
                      <div className="kv-item">
                        <span className="kv-label">{t('destinationApplication')}</span>
                        <strong className="kv-value">{authorization.client}</strong>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary btn-full"
                    disabled={pending.blocked}
                    onClick={() => {
                      if (pending.canSubmit()) complete(authorization);
                    }}
                  >
                    {t('continueToApplication2')}
                  </button>
                </>
              )}

              <div className={authorization.status === 'consent_required' ? 'consent-secondary' : 'btn-stack'}>
                {authorization.status !== 'login' && (
                  <Form
                    variant={authorization.status === 'consent_required' ? 'ghost' : 'secondary'}
                    className={authorization.status === 'consent_required' ? 'form-inline-action' : undefined}
                    fullWidth={authorization.status !== 'consent_required'}
                    disabled={pending.blocked}
                    submit={t('switchAccount')}
                    action={async () => {
                      if (!pending.canSubmit()) return;
                      await api(base + '/logout', {}, { isCurrent: pending.canSubmit });
                      pending.refresh();
                    }}
                  />
                )}

                {authorization.status === 'consent_required' ? (
                  <a href="/account">{t('backToYourAccount')}</a>
                ) : (
                  <Form
                    variant="ghost"
                    fullWidth
                    disabled={pending.blocked}
                    submit={t('returnToApplication')}
                    action={async () => {
                      if (!pending.canSubmit()) return;
                      try {
                        const result = await api<{ location: string }>(
                          base + '/authorization/cancel',
                          { transaction },
                          { isCurrent: pending.canSubmit },
                        );
                        location.assign(result.location);
                      } catch (err) {
                        if (err instanceof ApiError && err.message === 'invalid_authorization') {
                          pending.fail(err);
                        } else throw err;
                      }
                    }}
                  />
                )}
              </div>
            </div>
          )}
        </section>
      </main>
    </>
  );
}

function Loading() {
  const { t } = useI18n();
  return <p role="status">{t('loading')}</p>;
}

createRoot(document.getElementById('root')!).render(
  <I18nProvider>{adminPage || consentPage ? (
    <Suspense fallback={<main className="portal-stage"><Loading /></main>}>
      {adminPage ? <ProjectAdmin initialWorkspace={workspace} /> : consentPath && (
        <McpConsent projectName={csrf} transaction={transaction} requestPath={consentPath} preload={initialConsent} />
      )}
    </Suspense>
  ) : <Auth />}</I18nProvider>,
);
