import { useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  Callout,
  Field,
  Form,
  Icon,
  message,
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
    context?: SessionContext;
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
  zh,
  done,
  disabled = false,
  canSubmit,
  websiteTransaction,
}: {
  base: string;
  zh: boolean;
  done: (result?: { review: string }) => void | Promise<void>;
  disabled?: boolean;
  canSubmit?: () => boolean;
  websiteTransaction?: string;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const [withEmail, setWithEmail] = useState(false);

  if (!hasPasskeySupport()) return null;

  return (
    <div className="btn-stack">
      <Form
        zh={zh}
        variant="secondary"
        fullWidth
        submitIcon="passkey"
        disabled={disabled}
        submit={t('Sign in with a passkey', '使用通行密钥登录')}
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
        {t('Use email with a passkey', '输入邮箱后使用通行密钥')}
      </button>

      {withEmail && (
        <div className="surface-inset">
          <p className="field-help">
            {t(
              'Use this if your security key or browser requires your email first.',
              '若硬件密钥或浏览器未自动列出凭据，可先输入邮箱再调用通行密钥。',
            )}
          </p>
          <Form
            zh={zh}
            variant="secondary"
            fullWidth
            submitIcon="passkey"
            disabled={disabled}
            submit={t('Continue with passkey', '继续使用通行密钥')}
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
              label={t('Passkey email', '通行密钥邮箱')}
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
  zh,
  done,
  fullWidth = false,
  size = 'md',
}: {
  base: string;
  zh: boolean;
  done: () => void | Promise<void>;
  fullWidth?: boolean;
  size?: 'md' | 'sm';
}) {
  if (!hasPasskeySupport()) return null;
  return (
    <Form
      zh={zh}
      variant="secondary"
      size={size}
      fullWidth={fullWidth}
      submitIcon="passkey"
      submit={zh ? '使用通行密钥确认' : 'Confirm with a passkey'}
      action={async () => {
        await assertKey(base, { reauthenticate: true });
        await done();
      }}
    />
  );
}

export function AccountSecurity({ base, zh }: { base: string; zh: boolean }) {
  const t = (en: string, cn: string) => (zh ? cn : en);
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
    new Date(value).toLocaleString(zh ? 'zh-CN' : 'en', {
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
          <h1>{t('Account security', '账号安全')}</h1>
          {snapshot && (
            <p className="page-subtitle">
              {t(
                `Manage passkeys, active sign-in sessions, and your password for ${snapshot.account.email}.`,
                `管理 ${snapshot.account.email} 在当前登录地址的通行密钥、活跃会话与密码。`,
              )}
            </p>
          )}
        </div>
      </div>

      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {message(error, zh)}
        </Callout>
      )}

      {!snapshot && !error && (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">{t('Loading…', '加载中…')}</div>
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
                  <h2>{t('Confirm your identity', '确认身份')}</h2>
                  <p className="card-description">
                    {t(
                      'This security change requires a recent login. Confirm with your current password or a passkey, then retry.',
                      '此安全变更需要近期登录验证。请使用当前密码或通行密钥确认后再试。',
                    )}
                  </p>
                </div>
              </div>
              <div className="card-body">
                <Form
                  zh={zh}
                  variant="primary"
                  submit={t('Confirm password', '确认密码')}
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
                    label={t('Current password', '当前密码')}
                    autoComplete="current-password"
                    zh={zh}
                  />
                </Form>
                {Boolean(snapshot.keys.length) && hasPasskeySupport() && (
                  <>
                    <div className="or-divider">
                      <span>{t('or confirm with passkey', '或使用通行密钥确认')}</span>
                    </div>
                    <Form
                      zh={zh}
                      variant="secondary"
                      submitIcon="passkey"
                      submit={t('Confirm with a passkey', '使用通行密钥确认')}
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
              {t('Identity confirmed. Retry the change.', '身份已确认，请重试变更。')}
            </Callout>
          )}

          {/* Passkeys Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('Passkeys', '通行密钥')}</h2>
                <p className="card-description">
                  {t(
                    'Manage passkeys for this sign-in address. Your password always remains available.',
                    '管理此登录地址的通行密钥。你仍可随时使用密码登录。',
                  )}
                </p>
              </div>
            </div>
            <div className="card-body">
              {hasPasskeySupport() ? (
                <Form
                  key={version}
                  zh={zh}
                  disabled={confirm}
                  submitIcon="passkey"
                  submit={t('Add passkey', '添加通行密钥')}
                  action={async fields => {
                    if (await act(before => addKey(base, fields['new-passkey-name'], context, before))) {
                      setVersion(v => v + 1);
                      setConfirmed(false);
                    }
                  }}
                >
                  <Field
                    name="new-passkey-name"
                    label={t('New passkey name', '新通行密钥名称')}
                    placeholder={t('e.g. Work Laptop Touch ID, YubiKey', '例如：工作笔记本指纹、安全密钥')}
                    maxLength={100}
                  />
                </Form>
              ) : (
                <Callout tone="info">
                  {t(
                    'This browser does not support passkey registration.',
                    '此浏览器不支持登记通行密钥。',
                  )}
                </Callout>
              )}
            </div>
            {snapshot.keys.length === 0 ? (
              <div className="card-footer">
                <span className="field-help">
                  {t('No passkeys registered yet (up to 8 per host).', '尚未登记通行密钥（每个地址最多 8 枚）。')}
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
                          {t('Rename', '重命名')}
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
                          {t('Remove', '移除')}
                        </button>
                      </div>
                      {isRenaming && (
                        <div className="row-action-panel">
                          <Form
                            zh={zh}
                            variant="secondary"
                            size="sm"
                            disabled={confirm}
                            submit={t('Rename passkey', '重命名通行密钥')}
                            extraActions={
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setKeyAction(null)}
                              >
                                {t('Cancel', '取消')}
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
                              label={t('Passkey name', '通行密钥名称')}
                              initial={key.name}
                              maxLength={100}
                            />
                          </Form>
                        </div>
                      )}
                      {isRemoving && (
                        <div className="row-action-panel">
                          <Form
                            zh={zh}
                            variant="danger"
                            size="sm"
                            disabled={confirm}
                            submit={t('Remove passkey', '移除通行密钥')}
                            extraActions={
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setKeyAction(null)}
                              >
                                {t('Cancel', '取消')}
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
                              <span>{t('Confirm removal', '确认移除')}</span>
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
                <h2>{t('Active sessions', '登录会话')}</h2>
                <p className="card-description">
                  {consoleAccount
                    ? t('Review and end active console sessions.', '查看并结束活跃的控制台会话。')
                    : t(
                        'Ending a session also ends its website authorization codes and access tokens. Connected apps and website sessions are managed separately.',
                        '结束会话也会使它的网站授权码和访问令牌失效。已连接的应用和网站会话分别管理。',
                      )}
                </p>
              </div>
            </div>
            <ul className="item-list">
              {snapshot.sessions.map(session => (
                <li className="item-row" key={session.id}>
                  <div className="item-row-main">
                    <div className="item-row-title">
                      <span>
                        {session.current ? t('This session', '当前会话') : t('Other session', '其他会话')}
                      </span>
                      {session.current && (
                        <StatusBadge tone="success">{t('Current', '当前设备')}</StatusBadge>
                      )}
                    </div>
                    <div className="item-row-meta">
                      <span>
                        {t('Last active', '最后活动')}:{' '}
                        <time dateTime={session.last_seen}>{date(session.last_seen)}</time>
                      </span>
                      <span>·</span>
                      <span>
                        {t('Expires', '失效时间')}:{' '}
                        <time dateTime={session.expires_at}>{date(session.expires_at)}</time>
                      </span>
                    </div>
                  </div>
                  <Form
                    zh={zh}
                    variant={session.current ? 'secondary' : 'danger-outline'}
                    size="sm"
                    className="form-inline-action"
                    submit={
                      session.current
                        ? t('Sign out of this session', '退出当前会话')
                        : t('End this session', '结束此会话')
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
                <h2>{t('Change password', '修改密码')}</h2>
                <p className="card-description">
                  {consoleAccount
                    ? t(
                        'Changing your password signs you out of all console sessions and cancels your recovery link. Your passkeys remain available.',
                        '修改密码会退出你的所有控制台会话，并作废你的恢复链接。通行密钥仍可使用。',
                      )
                    : t(
                        'Changing your password signs you out of all sessions in this project, cancels your recovery link and pending sign-ins tied to your account, and disconnects its connected apps. Your passkeys stay available. Websites manage their own sessions.',
                        '修改密码会退出你在本项目的所有会话，作废恢复链接和已绑定到你账号的待用登录授权，并断开已连接的应用。通行密钥仍可使用。网站自行管理其会话。',
                      )}
                </p>
              </div>
            </div>
            <div className="card-body">
              <Form
                zh={zh}
                disabled={confirm}
                submit={t('Change password', '修改密码')}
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
                    label={t('New password', '新密码')}
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                    showMinLengthHint
                    zh={zh}
                  />
                  <PasswordField
                    name="repeat-account-password"
                    label={t('Confirm new password', '确认新密码')}
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                    zh={zh}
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
