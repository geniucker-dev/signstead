import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import { assertKey, credential, hasPasskeySupport, type Challenge, type SessionContext } from './passkeys';
import { api, ApiError, Callout, Field, Form, Icon, PasswordField, StatusBadge } from './shared';

type Key = { id: string; name: string };
type Session = { id: string; current: boolean; last_seen: string; expires_at: string };
export type Security = {
  account: { id: string; email: string };
  role?: 'member' | 'admin';
  keys: Key[];
  sessions: Session[];
};

const currentSession = (value: Security) => value.sessions.find(session => session.current)?.id;

function contextChange(initial: Security, value: Security) {
  if (value.account.id !== initial.account.id) return 'passkey_account_changed';
  if (currentSession(value) !== currentSession(initial)) return 'security_session_changed';
  return undefined;
}

async function addKey(base: string, name: string, context: SessionContext) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base + '/passkeys/register/start',
    context,
  );
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(request.publicKey);
  const registration = await credential(() => navigator.credentials.create({ publicKey }));
  await api(base + '/passkeys/register/finish', {
    id: request.id,
    name,
    credential: registration,
    ...context,
  });
}

export type InitialSecurity = { snapshot: Security } | { error: unknown };

export default function AccountSecurity({ base, initial }: { base: string; initial?: InitialSecurity }) {
  const { formatDateTime, formatError, t } = useI18n();

  const initialSnapshot = initial && 'snapshot' in initial ? initial.snapshot : undefined;
  const [snapshot, setSnapshot] = useState(initialSnapshot);
  const [error, setError] = useState(initial && 'error' in initial ? initial.error : undefined);
  const [confirm, setConfirm] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [version, setVersion] = useState(0);
  const [keyAction, setKeyAction] = useState<{ id: string; kind: 'rename' | 'remove' } | null>(null);
  const current = useRef(initialSnapshot);
  const generation = useRef(0);
  const read = () => api<Security>(base + '/passkeys');
  const signInPath = base === '/api/console' ? '/console' : '/login';

  function publish(value: Security) {
    current.current = value;
    setSnapshot(value);
  }

  useEffect(() => {
    const started = ++generation.current;
    if (!initial) {
      void read()
        .then(value => {
          if (generation.current === started) publish(value);
        })
        .catch(err => {
          if (generation.current === started) setError(err);
        });
    } else {
      current.current = initialSnapshot;
      setSnapshot(initialSnapshot);
      setError('error' in initial ? initial.error : undefined);
    }
    return () => {
      generation.current++;
      current.current = undefined;
    };
  }, [base, initial]);

  async function act(action: (before: () => Promise<Security>) => Promise<void>, signOut = false) {
    const initial = current.current;
    if (!initial) return false;
    const started = ++generation.current;
    let checked: Security | undefined;
    const check = async () => {
      const value = await read();
      const change = contextChange(initial, value);
      if (generation.current !== started || change) {
        checked = value;
        throw new ApiError(409, change ?? 'security_session_changed');
      }
      return value;
    };
    try {
      await action(check);
      if (signOut) {
        if (generation.current === started) location.replace(signInPath);
        return true;
      }
      const value = await check();
      publish(value);
      setError(undefined);
      return true;
    } catch (err) {
      if (generation.current !== started) return false;
      if (err instanceof ApiError && err.message === 'authentication_required') {
        location.replace(signInPath);
        return false;
      }
      if (err instanceof ApiError && err.message === 'recent_login_required') {
        setConfirm(true);
        setConfirmed(false);
        return false;
      }
      if (err instanceof ApiError && [409, 400].includes(err.status) && err.message !== 'passkey_cancelled') {
        const value = checked ?? await read();
        if (generation.current !== started) return false;
        const change = contextChange(initial, value);
        if (change) {
          generation.current++;
          publish(value);
          setConfirm(true);
          setConfirmed(false);
          setVersion(v => v + 1);
          setError(new ApiError(409, change));
          return false;
        }
      }
      throw err;
    }
  }

  async function confirmIdentity(action: (before: () => Promise<Security>) => Promise<void>) {
    if (await act(action)) {
      setConfirm(false);
      setConfirmed(true);
    }
  }

  const date = (value: string) =>
    formatDateTime(value, {
      dateStyle: 'medium',
      timeStyle: 'medium',
    });
  const sessionId = snapshot && currentSession(snapshot);
  const context =
    snapshot && sessionId ? { account_id: snapshot.account.id, current_session_id: sessionId } : undefined;
  const consoleAccount = base === '/api/console';

  return (
    <div className="form-stack" style={{ gap: 'var(--space-6)' }}>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('accountSecurity')}</h1>
          {snapshot && (
            <p className="page-subtitle">
              {t('managePasskeysActiveSignInSessionsAndYourPasswordFor', { email: snapshot.account.email })}
            </p>
          )}
        </div>
      </div>

      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {formatError(error)}
        </Callout>
      )}

      {!snapshot && !error && (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">{t('loading')}</div>
        </div>
      )}

      {snapshot && context && (
        <div
          key={context.account_id + '/' + context.current_session_id}
          className="form-stack"
          style={{ gap: 'var(--space-6)' }}
        >
          {confirm && (
            <section className="card">
              <div className="card-header">
                <div className="card-header-copy">
                  <h2>{t('confirmYourIdentity2')}</h2>
                  <p className="card-description">
                    {t('thisSecurityChangeRequiresARecentLoginConfirmWithYour')}
                  </p>
                </div>
              </div>
              <div className="card-body">
                <Form
                  variant="primary"
                  submit={t('confirmPassword')}
                  action={fields =>
                    confirmIdentity(() =>
                      api(base + '/reauthenticate', {
                        password: fields['security-password'],
                        ...context,
                      }),
                    )
                  }
                >
                  <PasswordField
                    name="security-password"
                    label={t('currentPassword')}
                    autoComplete="current-password"
                  />
                </Form>
                {Boolean(snapshot.keys.length) && hasPasskeySupport() && (
                  <>
                    <div className="or-divider">
                      <span>{t('orConfirmWithPasskey')}</span>
                    </div>
                    <Form
                      variant="secondary"
                      submitIcon="passkey"
                      submit={t('confirmWithAPasskey')}
                      action={() =>
                        confirmIdentity(async before => {
                          await assertKey(base, { reauthenticate: true, context, before });
                        })
                      }
                    />
                  </>
                )}
              </div>
            </section>
          )}

          {confirmed && (
            <Callout tone="success" role="status">
              {t('identityConfirmedRetryTheChange2')}
            </Callout>
          )}

          {/* Passkeys Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('passkeys')}</h2>
                <p className="card-description">
                  {t('managePasskeysForThisSignInAddressYourPasswordAlways')}
                </p>
              </div>
            </div>
            <div className="card-body">
              {hasPasskeySupport() ? (
                <Form
                  key={version}
                  disabled={confirm}
                  submitIcon="passkey"
                  submit={t('addPasskey')}
                  action={async fields => {
                    if (await act(() => addKey(base, fields['new-passkey-name'], context))) {
                      setVersion(v => v + 1);
                      setConfirmed(false);
                    }
                  }}
                >
                  <Field
                    name="new-passkey-name"
                    label={t('newPasskeyName')}
                    placeholder={t('eGWorkLaptopTouchIDYubiKey')}
                    help={t('newPasskeyNameHelp')}
                    required={false}
                    maxLength={100}
                  />
                </Form>
              ) : (
                <Callout tone="info">
                  {t('thisBrowserDoesNotSupportPasskeyRegistration')}
                </Callout>
              )}
            </div>
            {snapshot.keys.length === 0 ? (
              <div className="card-footer">
                <span className="field-help">
                  {t('noPasskeysRegisteredYetUpTo8PerHost')}
                </span>
              </div>
            ) : (
              <ul className="item-list" style={{ borderTop: '1px solid var(--border-subtle)' }}>
                {snapshot.keys.map(key => {
                  const isRenaming = keyAction?.id === key.id && keyAction.kind === 'rename';
                  const isRemoving = keyAction?.id === key.id && keyAction.kind === 'remove';
                  return (
                    <li className="item-row" key={key.id} style={{ alignItems: 'flex-start' }}>
                      <div className="item-row-main">
                        <div className="item-row-title">
                          <Icon name="passkey" size={16} />
                          <span>{key.name}</span>
                        </div>
                      </div>
                      <div className="btn-group">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={confirm}
                          aria-expanded={isRenaming}
                          onClick={() =>
                            setKeyAction(isRenaming ? null : { id: key.id, kind: 'rename' })
                          }
                        >
                          {t('rename')}
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost-danger btn-sm"
                          disabled={confirm}
                          aria-expanded={isRemoving}
                          onClick={() =>
                            setKeyAction(isRemoving ? null : { id: key.id, kind: 'remove' })
                          }
                        >
                          {t('remove')}
                        </button>
                      </div>
                      {isRenaming && (
                        <div className="row-action-panel">
                          <Form
                            variant="secondary"
                            size="sm"
                            disabled={confirm}
                            submit={t('renamePasskey')}
                            extraActions={
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setKeyAction(null)}
                              >
                                {t('cancel')}
                              </button>
                            }
                            action={async fields => {
                              if (
                                await act(() =>
                                  api(base + '/passkeys/change', {
                                    id: key.id,
                                    ...context,
                                    name: fields['name-' + key.id],
                                  }),
                                )
                              ) {
                                setConfirmed(false);
                                setKeyAction(null);
                              }
                            }}
                          >
                            <Field
                              name={'name-' + key.id}
                              label={t('passkeyName')}
                              initial={key.name}
                              maxLength={100}
                            />
                          </Form>
                        </div>
                      )}
                      {isRemoving && (
                        <div className="row-action-panel">
                          <Form
                            variant="danger"
                            size="sm"
                            disabled={confirm}
                            submit={t('removePasskey')}
                            extraActions={
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setKeyAction(null)}
                              >
                                {t('cancel')}
                              </button>
                            }
                            action={async () => {
                              if (
                                await act(() =>
                                  api(base + '/passkeys/change', {
                                    id: key.id,
                                    ...context,
                                  }),
                                )
                              ) {
                                setConfirmed(false);
                                setKeyAction(null);
                              }
                            }}
                          >
                            <label className="check-row">
                              <input type="checkbox" required />
                              <span>{t('confirmRemoval')}</span>
                            </label>
                          </Form>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Active Sessions Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('activeSessions')}</h2>
                <p className="card-description">
                  {consoleAccount
                    ? t('reviewAndEndActiveConsoleSessions')
                    : t('endingASessionAlsoEndsItsWebsiteAuthorizationCodesAnd')}
                </p>
              </div>
            </div>
            <ul className="item-list">
              {snapshot.sessions.map(session => (
                <li className="item-row" key={session.id}>
                  <div className="item-row-main">
                    <div className="item-row-title">
                      <span>
                        {session.current ? t('thisSession') : t('otherSession')}
                      </span>
                      {session.current && (
                        <StatusBadge tone="success">{t('current')}</StatusBadge>
                      )}
                    </div>
                    <div className="item-row-meta">
                      <span>
                        {t('lastActive')}:{' '}
                        <time dateTime={session.last_seen}>{date(session.last_seen)}</time>
                      </span>
                      <span>·</span>
                      <span>
                        {t('expires2')}:{' '}
                        <time dateTime={session.expires_at}>{date(session.expires_at)}</time>
                      </span>
                    </div>
                  </div>
                  <Form
                    variant={session.current ? 'secondary' : 'ghost-danger'}
                    size="sm"
                    className="form-inline-action"
                    submit={
                      session.current
                        ? t('signOutOfThisSession')
                        : t('endThisSession')
                    }
                    action={async () => {
                      await act(
                        () => api(base + '/sessions/revoke', { ...context, id: session.id }),
                        session.current,
                      );
                    }}
                  />
                </li>
              ))}
            </ul>
          </section>

          {/* Change Password Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('changePassword')}</h2>
                <p className="card-description">
                  {consoleAccount
                    ? t('changingYourPasswordSignsYouOutOfAllConsoleSessions')
                    : t('changingYourPasswordSignsYouOutOfAllSessionsIn')}
                </p>
              </div>
            </div>
            <div className="card-body">
              <Form
                disabled={confirm}
                submit={t('changePassword')}
                action={async fields => {
                  if (fields['new-account-password'] !== fields['repeat-account-password']) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await act(
                    () => api(base + '/password', { ...context, password: fields['new-account-password'] }),
                    true,
                  );
                }}
              >
                <div className="form-grid-2">
                  <PasswordField
                    name="new-account-password"
                    label={t('newPassword')}
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                    showMinLengthHint
                  />
                  <PasswordField
                    name="repeat-account-password"
                    label={t('confirmNewPassword')}
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                  />
                </div>
              </Form>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
