import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import { clearPasskeyPreferred, credential, hasPasskeySupport, markPasskeyPreferred, type Challenge, type SessionContext } from './passkeys';
import { isContextConflict, StepUpReauthDialog, type ReauthBase } from './reauth';
import { api, ApiError, Callout, Field, Form, Icon, PasswordField, ReauthCancelledError, StatusBadge, useStepUpReauth } from './shared';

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

async function addKey(base: ReauthBase, name: string, context: SessionContext, isCurrent: () => boolean) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base + '/passkeys/register/start',
    context,
    { isCurrent },
  );
  if (!isCurrent()) throw new ReauthCancelledError();
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(request.publicKey);
  const registration = await credential(() => navigator.credentials.create({ publicKey }));
  if (!isCurrent()) throw new ReauthCancelledError();
  await api(base + '/passkeys/register/finish', {
    id: request.id,
    name,
    credential: registration,
    ...context,
  }, { isCurrent });
  markPasskeyPreferred();
}

export type InitialSecurity = { snapshot: Security } | { error: unknown };

export default function AccountSecurity({ base, initial, onPasskeysChange }: {
  base: ReauthBase; initial?: InitialSecurity; onPasskeysChange?: (hasPasskeys: boolean) => void;
}) {
  const { formatDateTime, formatError, t } = useI18n();

  const initialSnapshot = initial && 'snapshot' in initial ? initial.snapshot : undefined;
  const [snapshot, setSnapshot] = useState(initialSnapshot);
  const [error, setError] = useState(initial && 'error' in initial ? initial.error : undefined);
  const [version, setVersion] = useState(0);
  const [keyAction, setKeyAction] = useState<{ id: string; kind: 'rename' | 'remove' } | null>(null);
  const current = useRef(initialSnapshot);
  const generation = useRef(0);
  const sessionId = snapshot && currentSession(snapshot);
  const context = snapshot && sessionId ? { account_id: snapshot.account.id, current_session_id: sessionId } : undefined;
  const reauth = useStepUpReauth(sessionId);
  const read = () => api<Security>(base + '/passkeys');
  const signInPath = base === '/api/console' ? '/console' : '/login';

  function clearStoredWorkspaceView() {
    try {
      sessionStorage.removeItem(base === '/api/console' ? 'signstead.console.view' : 'signstead.project_admin.section');
    } catch {}
  }

  function publish(value: Security) {
    current.current = value;
    setSnapshot(value);
    onPasskeysChange?.(value.keys.length > 0);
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

  function resetContext(value: Security, code: string) {
    reauth.cancel();
    generation.current++;
    publish(value);
    setKeyAction(null);
    setVersion(v => v + 1);
    setError(new ApiError(409, code));
  }

  async function refreshContext(initial: Security, started: number, code?: string) {
    try {
      const value = await read();
      if (generation.current !== started || current.current !== initial) return;
      const change = contextChange(initial, value) ?? code;
      if (change) resetContext(value, change);
      else {
        publish(value);
        if (value.keys.length === 0) clearPasskeyPreferred();
      }
    } catch (error) {
      if (generation.current !== started || current.current !== initial) return;
      if (error instanceof ApiError && error.status === 401) {
        clearStoredWorkspaceView();
        location.replace(signInPath);
      }
      else setError(error);
    }
  }

  function handleReauthContextError(error: ApiError, dialogGeneration?: number) {
    if (dialogGeneration !== undefined && !reauth.isActive(dialogGeneration)) return true;
    const initial = current.current;
    reauth.cancel(dialogGeneration);
    if (error.status === 401 || error.message === 'authentication_required') {
      clearStoredWorkspaceView();
      location.replace(signInPath);
    }
    else if (initial) void refreshContext(initial, ++generation.current, error.message);
    return true;
  }

  function handlePasskeyMissing() {
    const initial = current.current;
    if (initial) void refreshContext(initial, generation.current);
  }

  async function act(action: (isCurrent: () => boolean) => Promise<void>, signOut = false) {
    const initial = current.current;
    const expectedSession = initial && currentSession(initial);
    if (!initial || !expectedSession) return false;
    const started = ++generation.current;
    const isValid = () => generation.current === started && !!current.current && !contextChange(initial, current.current);
    try {
      await reauth.withReauth(({ isCurrent }) => action(isCurrent), { sessionId: expectedSession, isValid });
      if (generation.current !== started) return false;
      if (signOut) {
        clearStoredWorkspaceView();
        location.replace(signInPath);
        return true;
      }
      const value = await read();
      if (generation.current !== started) return false;
      const change = contextChange(initial, value);
      if (change) {
        resetContext(value, change);
        return false;
      }
      publish(value);
      setError(undefined);
      return true;
    } catch (error) {
      if (error instanceof ReauthCancelledError || generation.current !== started) return false;
      if ((error instanceof ApiError && error.status === 401) || isContextConflict(error)) {
        handleReauthContextError(error);
        return false;
      }
      if (error instanceof ApiError && [409, 400].includes(error.status) && error.message !== 'passkey_cancelled') {
        const value = await read();
        if (generation.current !== started) return false;
        const change = contextChange(initial, value);
        if (change) {
          resetContext(value, change);
          return false;
        }
        if (error.message === 'passkey_missing') {
          publish(value);
          if (value.keys.length === 0) clearPasskeyPreferred();
        }
      }
      throw error;
    }
  }

  const date = (value: string) =>
    formatDateTime(value, {
      dateStyle: 'medium',
      timeStyle: 'medium',
    });
  const consoleAccount = base === '/api/console';

  return (
    <div className="form-stack form-stack-lg">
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
          className="form-stack form-stack-lg"
        >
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
                  submitIcon="passkey"
                  submit={t('addPasskey')}
                  action={async fields => {
                    if (await act(isCurrent => addKey(base, fields['new-passkey-name'], context, isCurrent))) {
                      setVersion(v => v + 1);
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
              <ul className="item-list item-list-bordered">
                {snapshot.keys.map(key => {
                  const isRenaming = keyAction?.id === key.id && keyAction.kind === 'rename';
                  const isRemoving = keyAction?.id === key.id && keyAction.kind === 'remove';
                  return (
                    <li className="item-row item-row-top" key={key.id}>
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
                                await act(isCurrent =>
                                  api(base + '/passkeys/change', {
                                    id: key.id,
                                    ...context,
                                    name: fields['name-' + key.id],
                                  }, { isCurrent }),
                                )
                              ) {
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
                                await act(isCurrent =>
                                  api(base + '/passkeys/change', {
                                    id: key.id,
                                    ...context,
                                  }, { isCurrent }),
                                )
                              ) {
                                if (current.current?.keys.length === 0) clearPasskeyPreferred();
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
                        {t('expires')}:{' '}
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
                        isCurrent => api(base + '/sessions/revoke', { ...context, id: session.id }, { isCurrent }),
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
                submit={t('changePassword')}
                action={async fields => {
                  if (fields['new-account-password'] !== fields['repeat-account-password']) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await act(
                    isCurrent => api(base + '/password', { ...context, password: fields['new-account-password'] }, { isCurrent }),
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
      {reauth.open && context && (
        <StepUpReauthDialog
          key={reauth.generation}
          open={reauth.open}
          base={base}
          accountId={context.account_id}
          sessionId={reauth.sessionId}
          hasPasskeys={Boolean(snapshot?.keys.length)}
          canSubmit={() => reauth.isActive(reauth.generation)}
          onDone={() => reauth.complete(reauth.generation)}
          onCancel={() => reauth.cancel(reauth.generation)}
          onContextError={error => handleReauthContextError(error, reauth.generation)}
          onPasskeyMissing={handlePasskeyMissing}
        />
      )}
    </div>
  );
}
