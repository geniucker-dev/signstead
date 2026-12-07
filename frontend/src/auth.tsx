import { I18nProvider, preloadInitialLocale, useI18n } from './i18n/context';
import { lazy, Suspense, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { Account } from './account_portal';
import type { Consent } from './mcp_consent';
import type { Security } from './account_security';
import { ConsentTrust } from './consent-trust';
import { clearPasskeyPreferred, hasPasskeySupport, isPasskeyPreferred, PasskeyLogin, useConditionalPasskeyLogin } from './passkeys';
import { preloadPendingAuthorization, usePendingAuthorization } from './pending-authorization';
import {
  api,
  ApiError,
  Callout,
  Field,
  Form,
  Icon,
  init,
  PasswordField,
  Topbar,
  useLinkToken,
} from './shared';

const base = '/api/project';
const adminPage = location.pathname === '/admin';
const consentPage = location.pathname === '/consent';
preloadInitialLocale();
const csrf = init(base + '/csrf');
void csrf.catch(() => {});
const workspace = adminPage ? api<import('./project_admin_types').Details>(base + '/admin/workspace') : undefined;
void workspace?.catch(() => {});
const loadAdmin = () => import('./project_admin');
const loadConsent = () => import('./mcp_consent');
const loadSecurity = () => import('./account_security');
if (adminPage) void loadAdmin().catch(() => {});
if (consentPage) void loadConsent().catch(() => {});
const ProjectAdmin = lazy(loadAdmin);
const McpConsent = lazy(loadConsent);
const loadAccountPortal = () => import('./account_portal');
const AccountPortal = lazy(loadAccountPortal);
const invite = location.pathname === '/invite';
const recovery = location.pathname === '/recover';
const securityPage = location.pathname === '/account/security';
const account = location.pathname === '/account' || securityPage;
const initialAccount = location.pathname === '/account' ? api<Account>(base + '/account') : undefined;
const initialSecurity = securityPage ? api<Security>(base + '/passkeys') : undefined;
void initialAccount?.catch(() => {});
void initialSecurity?.catch(() => {});
if (securityPage) void loadSecurity().catch(() => {});
if (account) void loadAccountPortal().catch(() => {});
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
    if (!invite && !recovery) return;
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
      if (!current) return;
      setReady(true);
    })().catch(err => {
      if (current) setError(err);
    });
    return () => {
      current = false;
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

  const projectName = authorization?.project || project;
  const failed = Boolean(problem) || pending.failed;
  const denied = authorization?.status === 'denied';

  const loginView = !account && ready && !invite && !recovery && !failed &&
    (!authorization || authorization.status === 'login');
  const websiteTransaction = authorizationPath ? transaction ?? undefined : undefined;
  const passkeyPreferred = hasPasskeySupport() && isPasskeyPreferred();
  const [conditionalError, setConditionalError] = useState<unknown>();
  const conditional = useConditionalPasskeyLogin({
    base, enabled: loginView, canSubmit: pending.canSubmit, canFinish: pending.canFinishPasskey,
    websiteTransaction, done: complete, onError: error => setConditionalError(() => error),
  });

  if (account) return <Suspense fallback={<Loading />}>
    <AccountPortal project={project} initialAccount={initialAccount} initialSecurity={initialSecurity} />
  </Suspense>;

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
                  if (revokedPasskeys) clearPasskeyPreferred();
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
          {loginView && (
              <>
                <PasskeyLogin
                  preferred={passkeyPreferred}
                  beforeAssert={conditional.abort}
                  error={conditionalError}
                  onClearError={() => setConditionalError(undefined)}
                  base={base}
                  disabled={pending.blocked}
                  canSubmit={pending.canSubmit}
                  canFinish={pending.canFinishPasskey}
                  done={complete}
                  websiteTransaction={websiteTransaction}
                />
                {hasPasskeySupport() && (
                  <div className="or-divider">
                    <span>{t('orSignInWithPassword')}</span>
                  </div>
                )}
                <Form
                  variant={passkeyPreferred ? 'secondary' : 'primary'}
                  fullWidth
                  disabled={pending.blocked}
                  submit={t('signIn')}
                  action={async fields => {
                    setConditionalError(undefined);
                    await conditional.abort();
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
                    autocomplete="username webauthn"
                    onFocus={conditional.rearmOnFocus}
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
