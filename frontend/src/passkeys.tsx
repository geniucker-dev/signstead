import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  Callout,
  Field,
  Form,
  Icon,

  PasswordField,
  StatusBadge,
} from './shared';

type Challenge<T> = { id: string; publicKey: T };
type Key = { id: string; name: string };
type SessionContext = { account_id: string; current_session_id: string };
type Session = { id: string; current: boolean; last_seen: string; expires_at: string };
type Security = { account: { id: string; email: string }; keys: Key[]; sessions: Session[] };

const currentSession = (value: Security) => value.sessions.find(session => session.current)?.id;

function contextChange(initial: Security, value: Security) {
  if (value.account.id !== initial.account.id) return 'passkey_account_changed';
  if (currentSession(value) !== currentSession(initial)) return 'security_session_changed';
  return undefined;
}

export function hasPasskeySupport() {
  return (
    window.isSecureContext &&
    typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.prototype.toJSON === 'function' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
  );
}

async function credential(action: () => Promise<Credential | null>) {
  try {
    const result = await action();
    if (result instanceof PublicKeyCredential) return result.toJSON();
  } catch (error) {
    if (!(error instanceof DOMException)) throw error;
    if (error.name === 'InvalidStateError') throw new ApiError(400, 'passkey_duplicate');
  }
  throw new ApiError(400, 'passkey_cancelled');
}

async function assertKey(
  base: string,
  {
    email,
    reauthenticate = false,
    context,
    before,
    websiteTransaction,
  }: {
    email?: string;
    reauthenticate?: boolean;
    context?: Partial<SessionContext>;
    before?: () => Promise<unknown>;
    websiteTransaction?: string;
  } = {},
) {
  const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
    base + '/passkeys/assert/start',
    { email, reauthenticate, ...context },
  );
  await before?.();
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
  const assertion = await credential(() => navigator.credentials.get({ publicKey }));
  return api<{ review: string } | undefined>(base + '/passkeys/assert/finish', {
    id: request.id,
    credential: assertion,
    ...context,
    website_transaction: websiteTransaction,
  });
}

async function addKey(
  base: string,
  name: string,
  context: SessionContext,
  before: () => Promise<unknown>,
) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base + '/passkeys/register/start',
    context,
  );
  await before();
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(request.publicKey);
  const registration = await credential(() => navigator.credentials.create({ publicKey }));
  await api(base + '/passkeys/register/finish', {
    id: request.id,
    name,
    credential: registration,
    ...context,
  });
}

export function PasskeyLogin({
  base,

  done,
  disabled = false,
  canSubmit,
  websiteTransaction,
}: {
  base: string;

  done: (result?: { review: string }) => void | Promise<void>;
  disabled?: boolean;
  canSubmit?: () => boolean;
  websiteTransaction?: string;
}) {
  const { t } = useI18n();

  const [withEmail, setWithEmail] = useState(false);

  if (!hasPasskeySupport()) return null;

  return (
    <div className="btn-stack">
      <Form
        variant="secondary"
        fullWidth
        submitIcon="passkey"
        disabled={disabled}
        submit={t('signInWithAPasskey')}
        action={async () => {
          if (canSubmit && !canSubmit()) return;
          await done(await assertKey(base, { websiteTransaction }));
        }}
      />

      <button
        type="button"
        className="quiet-disclosure-btn"
        disabled={disabled}
        aria-expanded={withEmail}
        onClick={() => setWithEmail(v => !v)}
      >
        <Icon name={withEmail ? 'chevron-down' : 'chevron-right'} size={15} />
        {t('useEmailWithAPasskey')}
      </button>

      {withEmail && (
        <div className="surface-inset">
          <p className="field-help">
            {t('useThisIfYourSecurityKeyOrBrowserRequiresYour')}
          </p>
          <Form
            variant="secondary"
            fullWidth
            submitIcon="passkey"
            disabled={disabled}
            submit={t('continueWithPasskey')}
            action={async fields => {
              if (canSubmit && !canSubmit()) return;
              await done(
                await assertKey(base, {
                  email: fields['passkey-email'],
                  websiteTransaction,
                }),
              );
            }}
          >
            <Field
              name="passkey-email"
              type="email"
              label={t('passkeyEmail')}
              autocomplete="username"
              placeholder="alex@example.org"
            />
          </Form>
        </div>
      )}
    </div>
  );
}

export function ConfirmPasskey({
  base,
  sessionId,

  done,
  fullWidth = false,
  size = 'md',
}: {
  base: string;
  sessionId?: string;

  done: () => void | Promise<void>;
  fullWidth?: boolean;
  size?: 'md' | 'sm';
}) {
  const { t } = useI18n();
  if (!hasPasskeySupport()) return null;
  return (
    <Form
      variant="secondary"
      size={size}
      fullWidth={fullWidth}
      submitIcon="passkey"
      submit={t('confirmWithAPasskey')}
      action={async () => {
        await assertKey(base, { reauthenticate: true, context: sessionId ? { current_session_id: sessionId } : undefined });
        await done();
      }}
    />
  );
}

export function AccountSecurity({ base }: { base: string }) {
  const { formatDateTime, formatError, t } = useI18n();

  const [snapshot, setSnapshot] = useState<Security>();
  const [error, setError] = useState<unknown>();
  const [confirm, setConfirm] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [version, setVersion] = useState(0);
  const [keyAction, setKeyAction] = useState<{ id: string; kind: 'rename' | 'remove' } | null>(null);
  const current = useRef<Security | undefined>(undefined);
  const generation = useRef(0);
  const read = () => api<Security>(base + '/passkeys');
  const signInPath = base === '/api/console' ? '/console' : '/login';

  function publish(value: Security) {
    current.current = value;
    setSnapshot(value);
  }

  useEffect(() => {
    const started = ++generation.current;
    void read()
      .then(value => {
        if (generation.current === started) publish(value);
      })
      .catch(err => {
        if (generation.current === started) setError(err);
      });
    return () => {
      generation.current++;
      current.current = undefined;
    };
  }, [base]);

  async function act(action: (before: () => Promise<Security>) => Promise<void>, signOut = false) {
    const initial = current.current;
    if (!initial) return false;
    const started = ++generation.current;
    const check = async () => {
      const value = await read();
      const change = contextChange(initial, value);
      if (generation.current !== started || change) {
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
      if (err instanceof ApiError && [409, 400].includes(err.status)) {
        const value = await read();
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
        if (err.message === 'recent_login_required') {
          setConfirm(true);
          setConfirmed(false);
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
                    if (await act(before => addKey(base, fields['new-passkey-name'], context, before))) {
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
                          className="btn btn-danger-outline btn-sm"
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
                    variant={session.current ? 'secondary' : 'danger-outline'}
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
