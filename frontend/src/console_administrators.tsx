import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import { ReviewedDelivery } from './console_delivery';
import type { DeliveryAttempt, DeliverySession } from './delivery_state';
import { clearPasskeyPreferred, ConfirmPasskey, hasPasskeySupport, isPasskeyPreferred, PasskeyLogin, useConditionalPasskeyLogin } from './passkeys';
import {
  api, ApiError, Callout, CopyValueField, Field, Form, PasswordField, ReauthCancelledError, StatusBadge, Topbar, useLinkToken, type WithReauth,
} from './shared';

const base = '/api/console';

type Administrator = { id: string; email: string; disabled: boolean };
type Invitation = { id: string; email: string; expires_at: string };
type Directory = { users: Administrator[]; invites: Invitation[] };

export function Administrators({ session, beginDelivery, withReauth }: {
  session: DeliverySession;
  beginDelivery: () => DeliveryAttempt | undefined;
  withReauth: WithReauth;
}) {
  const { formatDateTime, formatError, t } = useI18n();
  const [directory, setDirectory] = useState<Directory>();
  const [error, setError] = useState<unknown>();
  const [delivery, setDelivery] = useState<{ attempt: DeliveryAttempt; email: string; url?: string }>();
  const [formVersion, setFormVersion] = useState(0);
  const active = useRef<DeliveryAttempt | undefined>(undefined);
  const generation = useRef(0);

  async function refresh() {
    const request = ++generation.current;
    const isCurrent = () => request === generation.current;
    try {
      const current = await api<Directory>(base + '/administrators', undefined, { isCurrent });
      if (isCurrent()) setDirectory(current);
    } catch (error) {
      if (isCurrent()) setError(error);
    }
  }

  function close(attempt: DeliveryAttempt) {
    if (active.current !== attempt) return;
    attempt.close();
    active.current = undefined;
    setDelivery(undefined);
  }

  useEffect(() => {
    void refresh();
    return () => {
      generation.current++;
      active.current?.close();
    };
  }, [session.current_session_id]);

  return <>
    <header className="page-header"><div className="page-header-copy"><h1>{t('administrators')}</h1></div></header>
    {Boolean(error) && <Callout tone="danger" role="alert">{formatError(error)}</Callout>}
    <section className="card">
      <div className="card-header"><h2>{t('inviteInstanceAdministrator')}</h2></div>
      <div className="card-body">
        <Form key={formVersion} submit={t('generateInvitationLinks')} action={async fields => {
          const email = fields.email.trim();
          let discarded = false;
          await withReauth(async ({ sessionId, isCurrent }) => {
            const attempt = beginDelivery();
            if (!attempt) throw new ApiError(409, 'security_session_changed');
            active.current = attempt;
            setDelivery({ attempt, email });
            try {
              const result = await api<{ url: string }>(base + '/administrators/invite', { email },
                { deliverySession: sessionId, isCurrent: () => attempt.isCurrent() && isCurrent() });
              if (!attempt.isCurrent()) throw new ReauthCancelledError();
              if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
              setDelivery({ attempt, email, url: result.url });
            } catch (err) {
              if (!attempt.isCurrent()) {
                discarded = true;
                throw new ReauthCancelledError();
              }
              close(attempt);
              throw err;
            }
          }, { sessionId: session.current_session_id, isValid: () => !discarded });
          setFormVersion(version => version + 1);
          void refresh();
        }}>
          <Field name="email" type="email" label={t('administratorEmail')} />
        </Form>
      </div>
    </section>
    {directory && <>
      <section className="card">
        <div className="card-header"><h2>{t('consoleAccounts')}</h2></div>
        <ul className="item-list">{directory.users.map(user => <li className="item-row" key={user.id}>
          <div className="item-row-title">{user.email}
            <StatusBadge tone={user.disabled ? 'danger' : 'success'}>{t(user.disabled ? 'disabled' : 'enabled')}</StatusBadge>
          </div>
          <Form variant={user.disabled ? 'secondary' : 'ghost-danger'} size="sm" className="form-inline-action"
            submit={t(user.disabled ? 'enableAdministrator' : 'disableAdministrator')} action={async () => {
              await withReauth(({ sessionId, isCurrent }) =>
                api(`${base}/administrators/${user.id}/access`, { operation: user.disabled ? 'enable' : 'disable' },
                  { deliverySession: sessionId, isCurrent }), { sessionId: session.current_session_id });
              await refresh();
            }} />
        </li>)}</ul>
      </section>
      {directory.invites.length > 0 && <section className="card">
        <div className="card-header"><h2>{t('pendingAdministratorInvites')}</h2></div>
        <ul className="item-list">{directory.invites.map(invite => <li className="item-row" key={invite.id}>
          <div className="item-row-main">
            <div className="item-row-title">{invite.email}</div>
            <div className="item-row-meta">{t('expires')} <time dateTime={invite.expires_at}>{formatDateTime(invite.expires_at)}</time></div>
          </div>
          <Form variant="ghost-danger" size="sm" className="form-inline-action" submit={t('revokeInvitation')} action={async () => {
            await withReauth(({ sessionId, isCurrent }) =>
              api(`${base}/administrators/invites/${invite.id}/revoke`, {},
                { deliverySession: sessionId, isCurrent }), { sessionId: session.current_session_id });
            await refresh();
          }} />
        </li>)}</ul>
      </section>}
    </>}
    {delivery?.attempt.isCurrent() && <ReviewedDelivery key={delivery.attempt.id} path={base + '/administrators/delivery-status'}
      session={session} attempt={delivery.attempt} issued={Boolean(delivery.url)} title={t('administratorInvitation')}
      close={() => close(delivery.attempt)} lose={err => { close(delivery.attempt); setError(err); }}>
      <p>{delivery.email}</p>
      {delivery.url && <CopyValueField label={t('invitationLink')} value={delivery.url} />}
    </ReviewedDelivery>}
  </>;
}

type Preview = { email: string; existing: boolean };

export function AdministratorLink({ recovery }: { recovery: boolean }) {
  const { formatError, t } = useI18n();
  const token = useLinkToken();
  const [preview, setPreview] = useState<Preview>();
  const previewRef = useRef(preview);
  previewRef.current = preview;
  const [revokePasskeys, setRevokePasskeys] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState<string>();
  const [account, setAccount] = useState<string>();
  const [sessionId, setSessionId] = useState<string>();
  const [hasPasskeys, setHasPasskeys] = useState(false);
  const showPasskey = hasPasskeys && hasPasskeySupport();
  const [confirmed, setConfirmed] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();

  const showLogin = ready && Boolean(preview?.existing) && !account;
  const passkeyPreferred = hasPasskeySupport() && isPasskeyPreferred();
  const [conditionalError, setConditionalError] = useState<unknown>();
  const completeLogin = (result?: { sessionId?: string }) => loadAccount(result?.sessionId);
  const conditional = useConditionalPasskeyLogin({
    base, enabled: showLogin, done: completeLogin,
    onError: err => setConditionalError(() => err),
  });

  async function loadAccount(confirmedSessionId?: string, isCurrent = () => true) {
    try {
      const listing = await api<{ email: string; current_session_id: string; has_passkeys?: boolean }>(
        base + '/projects', undefined, { isCurrent },
      );
      if (!isCurrent()) return;
      setAccount(listing.email);
      setSessionId(listing.current_session_id);
      setHasPasskeys(Boolean(listing.has_passkeys));
      setConfirmed(Boolean(confirmedSessionId) && listing.current_session_id === confirmedSessionId &&
        listing.email === previewRef.current?.email);
    } catch (err) {
      if (!isCurrent()) return;
      if (!(err instanceof ApiError) || err.status !== 401) throw err;
      setAccount(undefined);
      setSessionId(undefined);
      setHasPasskeys(false);
      setConfirmed(false);
    }
  }

  useEffect(() => {
    let current = true;
    setError(undefined);
    setReady(false);
    setConfirmed(false);
    void (async () => {
      if (recovery) {
        const result = await api<{ email: string; revoke_passkeys: boolean }>(
          base + '/recovery/preview',
          { token },
        );
        if (current) {
          setRecoveryEmail(result.email);
          setRevokePasskeys(result.revoke_passkeys);
        }
      } else {
        const result = await api<Preview>(base + '/admin-invite', { token });
        if (!current) return;
        setPreview(result);
        if (result.existing) await loadAccount(undefined, () => current);
      }
      if (current) setReady(true);
    })().catch(err => {
      if (current) setError(err);
    });
    return () => {
      current = false;
    };
  }, [token, recovery]);

  async function handleAuthenticationError(err: unknown) {
    if (!(err instanceof ApiError)) return;
    if (err.status === 401 || err.message === 'authentication_required') {
      setAccount(undefined);
      setSessionId(undefined);
      setHasPasskeys(false);
      setConfirmed(false);
    }
    if (err.message === 'recent_login_required') setConfirmed(false);
    if (err.status === 409 && err.message === 'security_session_changed') {
      setConfirmed(false);
      await loadAccount().catch(refreshError => setError(refreshError));
    }
  }

  async function authenticatedAction(action: () => Promise<void>) {
    try {
      await action();
    } catch (err) {
      await handleAuthenticationError(err);
      throw err;
    }
  }

  const title = recovery
    ? t('recoverConsoleAccess')
    : t('administratorInvitation');

  return (
    <>
      <Topbar auth homeHref="/console" />
      <main className="auth-stage">
        <section className="auth-card">
          <div className="auth-header">
            <h1>{title}</h1>
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {formatError(error)}
            </Callout>
          )}

          {!ready && !error && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">{t('checking')}</div>
            </div>
          )}

          {ready && recoveryEmail && (
            <>
              <div className="surface-inset">
                <div className="kv-item">
                  <span className="kv-label">{t('consoleAccount')}</span>
                  <strong className="kv-value">{recoveryEmail}</strong>
                </div>
              </div>
              <Callout tone={revokePasskeys ? 'warning' : 'info'}>
                {revokePasskeys
                  ? t('existingConsoleSessionsAndPasskeysAreRevoked')
                  : t('thisResetSignsOutExistingConsoleSessionsAndPreservesRegistered')}
              </Callout>
            </>
          )}

          {ready && preview && (
            <div className="surface-inset">
              <div className="kv-grid">
                <div className="kv-item">
                  <span className="kv-label">{t('consoleAccount')}</span>
                  <strong className="kv-value">{preview.email}</strong>
                </div>
                <div className="kv-item">
                  <span className="kv-label">{t('grantedScope')}</span>
                  <div className="tag-list">
                    <span className="tag">{t('instanceAdministrator')}</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {ready && (recovery || !preview?.existing) && (
            <Form
              fullWidth
              submit={
                recovery
                  ? t('resetPassword')
                  : t('acceptAdministratorInvitation')
              }
              action={async fields => {
                if (fields.password !== fields.confirm_password) {
                  throw new ApiError(400, 'password_mismatch');
                }
                await api(base + (recovery ? '/recovery' : '/admin-invite/accept'), {
                  token,
                  password: fields.password,
                });
                if (recovery && revokePasskeys) clearPasskeyPreferred();
                location.assign('/console');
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
                label={t('confirmPassword')}
                autoComplete="new-password"
                minLength={12}
              />
            </Form>
          )}

          {showLogin && preview && (
            <>
              <PasskeyLogin base={base} done={completeLogin} preferred={passkeyPreferred}
                beforeAssert={conditional.abort} error={conditionalError} onClearError={() => setConditionalError(undefined)} />
              {hasPasskeySupport() && (
                <div className="or-divider">
                  <span>{t('orSignInWithPassword')}</span>
                </div>
              )}
              <Form
                fullWidth
                submit={t('signIn')}
                variant={passkeyPreferred ? 'secondary' : 'primary'}
                action={async fields => {
                  setConditionalError(undefined);
                  await conditional.abort();
                  let loginSessionId: string | undefined;
                  await api(base + '/login', fields, {
                    onHeaders: headers => { loginSessionId = headers.get('x-signstead-session-id') ?? undefined; },
                  });
                  await loadAccount(loginSessionId);
                }}
              >
                <Field
                  name="email"
                  label={t('email')}
                  type="email"
                  initial={preview.email}
                  autocomplete="username webauthn"
                  onFocus={conditional.rearmOnFocus}
                />
                <PasswordField
                  name="password"
                  label={t('password')}
                  autoComplete="current-password"
                />
              </Form>
            </>
          )}

          {ready && preview?.existing && account && (
            <div className="form-stack">
              {account !== preview.email ? (
                <Callout tone="warning" role="alert">
                  {t('youAreSignedInAsAccountSwitchToEmailTo', { account, email: preview.email })}
                </Callout>
              ) : confirmed ? (
                <Form
                  fullWidth
                  submit={t('acceptAdministratorInvitation')}
                  action={() =>
                    authenticatedAction(async () => {
                      await api(base + '/admin-invite/accept', {
                        token,
                        ...(sessionId ? { current_session_id: sessionId } : {}),
                      });
                      location.assign('/console');
                    })
                  }
                />
              ) : (
                <>
                  <Callout tone="info">
                    {t('youAreSignedInAsAccountConfirmYourIdentityTo', { account })}
                  </Callout>
                  {showPasskey && <>
                    <ConfirmPasskey base={base} sessionId={sessionId} variant="primary" fullWidth
                      done={() => loadAccount(sessionId)} onError={handleAuthenticationError} />
                    <div className="or-divider"><span>{t('orConfirmWithPassword')}</span></div>
                  </>}
                  <Form
                    variant={showPasskey ? 'secondary' : 'primary'}
                    fullWidth
                    submit={t('confirmPassword')}
                    action={fields =>
                      authenticatedAction(async () => {
                        await api(base + '/reauthenticate', {
                          ...fields,
                          ...(sessionId ? { current_session_id: sessionId } : {}),
                        });
                        await loadAccount(sessionId);
                      })
                    }
                  >
                    <PasswordField
                      name="password"
                      label={t('currentPassword')}
                      autoComplete="current-password"
                    />
                  </Form>
                </>
              )}
              <Form
                variant="secondary"
                fullWidth
                submit={t('switchConsoleAccount')}
                action={async () => {
                  await api(base + '/logout', {});
                  try { sessionStorage.removeItem('signstead.console.view'); } catch {}
                  setAccount(undefined);
                  setSessionId(undefined);
                  setHasPasskeys(false);
                  setConditionalError(undefined);
                  setConfirmed(false);
                }}
              />
            </div>
          )}

          <div className="text-center">
            <a href="/console" className="text-sm">
              {t('backToConsole')}
            </a>
          </div>
        </section>
      </main>
    </>
  );
}
