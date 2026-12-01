import { useEffect, useRef, useState } from 'react';
import { ReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './console_delivery';
import { ConfirmPasskey, hasPasskeySupport, PasskeyLogin } from './passkeys';
import {
  api,
  ApiError,
  Callout,
  CopyValueField,
  Field,
  Form,
  Icon,
  init,
  message,
  PasswordField,
  StatusBadge,
  Topbar,
  useLanguage,
  useLinkToken,
} from './shared';

const base = '/api/console';

type Project = { id: string; name: string; host: string | null; state: string };
type Scope = { instance_admin: boolean; projects: string[] };
type Administrator = Scope & { id: string; email: string; disabled: boolean };
type Invitation = Scope & { id: string; email: string; expires_at: string };
type Directory = {
  users: Administrator[];
  invites: Invitation[];
  events: { actor: string | null; action: string; target: string; at: string }[];
};

export function Administrators({
  projects,
  zh,
  beginDelivery,
  isCurrentView,
  session,
  refreshScope,
}: {
  projects: Project[];
  zh: boolean;
  beginDelivery: () => DeliveryAttempt | undefined;
  isCurrentView: () => boolean;
  session: DeliverySession;
  refreshScope: () => Promise<(DeliverySession & { instance_admin: boolean }) | undefined>;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const [directory, setDirectory] = useState<Directory>();
  const [error, setError] = useState<unknown>();
  const [instance, setInstance] = useState(false);
  const [formVersion, setFormVersion] = useState(0);
  const [delivery, setDelivery] = useState<{
    attempt: DeliveryAttempt;
    email: string;
    scope: Scope;
    url?: string;
  }>();
  const activeDelivery = useRef<DeliveryAttempt>(undefined);
  const directoryRequest = useRef(0);

  function endDelivery(attempt: DeliveryAttempt) {
    if (!attempt.isCurrent()) return false;
    attempt.close();
    activeDelivery.current = undefined;
    setDelivery(undefined);
    return true;
  }

  async function inScope<T>(action: () => Promise<T>): Promise<T | undefined> {
    try {
      return await action();
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 403 || err.message !== 'access_denied') throw err;
      const current = await refreshScope();
      if (current?.current_session_id === session.current_session_id && current.instance_admin) throw err;
    }
  }

  async function refresh(attempt?: DeliveryAttempt) {
    const request = ++directoryRequest.current;
    const isCurrent = () =>
      directoryRequest.current === request && isCurrentView() && (!attempt || attempt.isCurrent());
    try {
      const current = await api<Directory>(base + '/administrators', undefined, { isCurrent });
      if (isCurrent()) setDirectory(current);
    } catch (err) {
      if (!isCurrent()) return;
      if (err instanceof ApiError && err.status === 403) {
        if (activeDelivery.current) endDelivery(activeDelivery.current);
        await refreshScope();
      }
      if (isCurrentView() && request === directoryRequest.current) setError(err);
    }
  }

  useEffect(() => {
    void refresh().catch(setError);
  }, []);

  const projectName = (id: string) => {
    const project = projects.find(item => item.id === id);
    return project ? (project.host ? `${project.name} (${project.host})` : project.name) : id;
  };

  const scopeLabel = (scope: Scope) =>
    scope.instance_admin
      ? t('Instance administrator', '实例管理员')
      : scope.projects.map(projectName).join(' · ') || t('No projects', '无项目');

  async function change(id: string, operation: string, project_id?: string) {
    await inScope(() => api(base + '/administrators/' + id + '/access', { operation, project_id }));
    const scope = await refreshScope();
    if (scope?.current_session_id === session.current_session_id && scope.instance_admin) await refresh();
  }

  const delegatableProjects = projects.filter(project => project.state !== 'retired');

  return (
    <div className="form-stack" style={{ gap: 'var(--space-6)' }}>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('Administrators', '管理员')}</h1>
          <p className="page-subtitle">
            {t(
              'Delegate specific projects to teammates or invite additional instance administrators.',
              '向协作者委派指定项目，或邀请新的实例管理员共同维护。',
            )}
          </p>
        </div>
      </div>

      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {message(error, zh)}
        </Callout>
      )}

      {/* Invite an Administrator Card */}
      <section className="card">
        <div className="card-header">
          <div className="card-header-copy">
            <h2>{t('Invite an administrator', '邀请管理员')}</h2>
            <p className="card-description">
              {t(
                'Choose the exact access level before generating a single-use 7-day invitation link.',
                '先选择权限级别，再生成有效期 7 天的一次性私密管理员邀请链接。',
              )}
            </p>
          </div>
        </div>
        <div className="card-body">
          <Form
            key={formVersion}
            zh={zh}
            disabled={!instance && delegatableProjects.length === 0}
            submit={t('Create administrator invitation', '创建管理员邀请')}
            action={async fields => {
              const scope = {
                instance_admin: instance,
                projects: instance
                  ? []
                  : delegatableProjects
                      .filter(project => fields['delegate-' + project.id] === 'on')
                      .map(project => project.id),
              };
              const attempt = beginDelivery();
              if (!attempt) return;
              activeDelivery.current = attempt;
              const pending = { attempt, email: fields['admin-email'].trim().toLowerCase(), scope };
              setDelivery(pending);
              try {
                const invitation = await api<{ url: string }>(
                  base + '/administrators/invite',
                  {
                    email: fields['admin-email'],
                    instance_admin: scope.instance_admin,
                    project_ids: scope.projects,
                  },
                  { deliverySession: session.current_session_id, isCurrent: attempt.isCurrent },
                );
                if (!attempt.isCurrent()) return;
                setDelivery({ ...pending, url: invitation.url });
                setInstance(false);
                setFormVersion(version => version + 1);
                void refresh(attempt).catch(err => {
                  if (attempt.isCurrent()) setError(err);
                });
              } catch (err) {
                if (!endDelivery(attempt)) return;
                if (err instanceof ApiError && (err.message === 'security_session_changed' || err.status === 403)) {
                  const current = await refreshScope();
                  if (current?.current_session_id !== session.current_session_id || !current.instance_admin) return;
                }
                throw err;
              }
            }}
          >
            <Field
              name="admin-email"
              label={t('Administrator email', '管理员邮箱')}
              type="email"
              autocomplete="email"
              placeholder="teammate@example.org"
            />

            <div className="field field-full">
              <span className="field-label">{t('Access role', '权限级别')}</span>
              <div className="choice-grid">
                <label className={`choice-card${!instance ? ' is-selected' : ''}`}>
                  <input
                    type="radio"
                    name="admin-role-choice"
                    checked={!instance}
                    onChange={() => setInstance(false)}
                  />
                  <span>
                    <span className="choice-card-title">
                      {t('Project administrator', '项目管理员')}
                    </span>
                    <span className="choice-card-desc">
                      {t(
                        'Manage members, groups, and applications for selected projects only.',
                        '仅管理所选项目的成员、用户组与应用，无法修改实例级设置。',
                      )}
                    </span>
                  </span>
                </label>

                <label className={`choice-card${instance ? ' is-selected' : ''}`}>
                  <input
                    type="radio"
                    name="admin-role-choice"
                    checked={instance}
                    onChange={() => setInstance(true)}
                  />
                  <span>
                    <span className="choice-card-title">
                      {t('Instance administrator', '实例管理员')}
                    </span>
                    <span className="choice-card-desc">
                      {t(
                        'Full access to all projects, login domains, administrators, and instance events.',
                        '拥有全部项目、域名绑定、管理员与实例审计的完整权限。',
                      )}
                    </span>
                  </span>
                </label>
              </div>
            </div>

            {!instance && (
              <div className="surface-inset">
                <span className="field-label">{t('Projects to delegate', '委派项目')}</span>
                {delegatableProjects.length === 0 ? (
                  <p className="field-help">
                    {t(
                      'No active or draft projects available to delegate. Create a project first or invite an instance administrator.',
                      '当前没有可委派的非退役项目。请先创建项目，或改选实例管理员。',
                    )}
                  </p>
                ) : (
                  delegatableProjects.map(project => (
                    <label className="check-row" key={project.id}>
                      <input name={'delegate-' + project.id} type="checkbox" />
                      <span>
                        <strong>{project.name}</strong>
                        {project.host && (
                          <>
                            {' '}
                            <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: '0.82rem' }}>
                              ({project.host})
                            </span>
                          </>
                        )}
                      </span>
                    </label>
                  ))
                )}
              </div>
            )}
          </Form>
        </div>
      </section>

      {directory && (
        <>
          {/* Console Accounts Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('Console accounts', '控制台账号')}</h2>
              </div>
            </div>
            <ul className="item-list">
              {directory.users.map(user => (
                <li className="item-row" key={user.id} style={{ alignItems: 'flex-start' }}>
                  <div className="item-row-main">
                    <div className="item-row-title">
                      <span>{user.email}</span>
                      {user.disabled ? (
                        <StatusBadge tone="danger">{t('Disabled', '已禁用')}</StatusBadge>
                      ) : (
                        <StatusBadge tone="success">{t('Enabled', '已启用')}</StatusBadge>
                      )}
                      {user.instance_admin && (
                        <StatusBadge tone="info" dot={false}>
                          {t('Instance administrator', '实例管理员')}
                        </StatusBadge>
                      )}
                    </div>

                    {user.projects.length > 0 && (
                      <div className="form-stack" style={{ gap: '0.4rem', marginTop: '0.35rem' }}>
                        {user.projects.map(id => (
                          <div
                            key={id}
                            style={{
                              display: 'flex',
                              flexWrap: 'wrap',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: '0.5rem',
                              padding: '0.35rem 0.65rem',
                              borderRadius: 'var(--radius-sm)',
                              background: 'var(--bg-surface-subtle)',
                              border: '1px solid var(--border-subtle)',
                            }}
                          >
                            <span style={{ fontSize: 'var(--text-sm)' }}>{projectName(id)}</span>
                            <Form
                              zh={zh}
                              variant="ghost"
                              size="sm"
                              className="form-inline-action"
                              submit={t('Revoke project access', '撤销项目权限')}
                              action={() => change(user.id, 'remove_project', id)}
                            />
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="btn-group">
                    {user.instance_admin && (
                      <Form
                        zh={zh}
                        variant="secondary"
                        size="sm"
                        className="form-inline-action"
                        submit={t('Remove instance access', '撤销实例权限')}
                        action={() => change(user.id, 'remove_instance')}
                      />
                    )}
                    <Form
                      zh={zh}
                      variant={user.disabled ? 'secondary' : 'danger-outline'}
                      size="sm"
                      className="form-inline-action"
                      submit={user.disabled ? t('Enable account', '启用账号') : t('Disable account', '禁用账号')}
                      action={() => change(user.id, user.disabled ? 'enable' : 'disable')}
                    />
                  </div>
                </li>
              ))}
            </ul>
          </section>

          {/* Pending Invitations Card */}
          <section className="card">
            <div className="card-header">
              <div className="card-header-copy">
                <h2>{t('Pending administrator invitations', '待接受的管理员邀请')}</h2>
              </div>
            </div>
            {!directory.invites.length ? (
              <div className="card-body">
                <p className="field-help">{t('No pending invitations.', '暂无待接受的邀请。')}</p>
              </div>
            ) : (
              <ul className="item-list">
                {directory.invites.map(invite => (
                  <li className="item-row" key={invite.id}>
                    <div className="item-row-main">
                      <div className="item-row-title">
                        <span>{invite.email}</span>
                        <StatusBadge tone="warning">{t('Pending', '待接受')}</StatusBadge>
                      </div>
                      <div className="item-row-meta">
                        <span>{scopeLabel(invite)}</span>
                        <span>·</span>
                        <span>
                          {t('Expires', '过期时间')}{' '}
                          <time dateTime={invite.expires_at}>
                            {new Date(invite.expires_at).toLocaleString(zh ? 'zh-CN' : 'en')}
                          </time>
                        </span>
                      </div>
                    </div>
                    <Form
                      zh={zh}
                      variant="danger-outline"
                      size="sm"
                      className="form-inline-action"
                      submit={t('Revoke invitation', '撤销邀请')}
                      action={async () => {
                        await inScope(() => api(base + '/administrators/invites/' + invite.id + '/revoke', {}));
                        await refresh();
                      }}
                    />
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}

      {delivery?.attempt.isCurrent() && (
        <ReviewedDelivery
          key={delivery.attempt.id}
          path={base + '/administrators/delivery-status'}
          session={session}
          attempt={delivery.attempt}
          issued={Boolean(delivery.url)}
          zh={zh}
          title={t('Administrator invitation', '管理员邀请')}
          lose={err => {
            if (!endDelivery(delivery.attempt)) return;
            setError(err);
            void refreshScope().catch(scopeErr => {
              if (isCurrentView()) setError(scopeErr);
            });
          }}
          close={() => {
            if (endDelivery(delivery.attempt) && delivery.url) void refresh().catch(setError);
          }}
        >
          {delivery.url && (
            <>
              <div className="surface-inset">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span className="kv-label">{t('Administrator email', '管理员邮箱')}</span>
                    <strong className="kv-value">{delivery.email}</strong>
                  </div>
                  <div className="kv-item">
                    <span className="kv-label">{t('Granted scope', '授予权限范围')}</span>
                    <span className="kv-value">{scopeLabel(delivery.scope)}</span>
                  </div>
                </div>
              </div>
              <CopyValueField
                value={delivery.url}
                label={t('Administrator invitation link', '管理员邀请链接')}
                zh={zh}
                help={t(
                  'Send this single-use link privately. It expires in seven days.',
                  '请私下发送此单次链接，有效期为七天。',
                )}
              />
            </>
          )}
        </ReviewedDelivery>
      )}
    </div>
  );
}

type Preview = Scope & { email: string; existing: boolean };

export function AdministratorLink({ recovery }: { recovery: boolean }) {
  const { lang, setLang, t, zh } = useLanguage();
  const token = useLinkToken();
  const [preview, setPreview] = useState<Preview>();
  const [revokePasskeys, setRevokePasskeys] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState<string>();
  const [account, setAccount] = useState<string>();
  const [confirmed, setConfirmed] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();

  async function loadAccount() {
    try {
      setAccount((await api<{ email: string }>(base + '/projects')).email);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) throw err;
      setAccount(undefined);
    }
  }

  useEffect(() => {
    let current = true;
    setError(undefined);
    setReady(false);
    setConfirmed(false);
    void (async () => {
      await init(base + '/csrf');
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
        if (result.existing) await loadAccount();
      }
      if (current) setReady(true);
    })().catch(err => {
      if (current) setError(err);
    });
    return () => {
      current = false;
    };
  }, [token, recovery]);

  async function authenticatedAction(action: () => Promise<void>) {
    try {
      await action();
    } catch (err) {
      if (err instanceof ApiError && err.message === 'authentication_required') {
        setAccount(undefined);
        setConfirmed(false);
      }
      if (err instanceof ApiError && err.message === 'recent_login_required') setConfirmed(false);
      throw err;
    }
  }

  const title = recovery
    ? t('Recover console access', '恢复控制台访问')
    : t('Administrator invitation', '管理员邀请');

  return (
    <>
      <Topbar homeHref="/console" lang={lang} onLangChange={setLang} />
      <main className="auth-stage">
        <section className="auth-card">
          <div className="auth-header">
            <span className="auth-context-chip">
              <Icon name="shield" size={14} />
              {recovery ? t('Console Recovery', '控制台账号恢复') : t('Administrator Invitation', '管理员邀请')}
            </span>
            <h1>{title}</h1>
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {message(error, zh)}
            </Callout>
          )}

          {!ready && !error && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">{t('Checking…', '正在核对…')}</div>
            </div>
          )}

          {ready && recoveryEmail && (
            <>
              <div className="surface-inset">
                <div className="kv-item">
                  <span className="kv-label">{t('Console account', '控制台账号')}</span>
                  <strong className="kv-value">{recoveryEmail}</strong>
                </div>
              </div>
              <Callout tone={revokePasskeys ? 'warning' : 'info'}>
                {revokePasskeys
                  ? t(
                      'Existing console sessions and passkeys are revoked.',
                      '现有控制台会话和通行密钥已吊销。',
                    )
                  : t(
                      'This reset signs out existing console sessions and preserves registered passkeys.',
                      '此次重设会退出现有控制台会话，并保留已登记的通行密钥。',
                    )}
              </Callout>
            </>
          )}

          {ready && preview && (
            <div className="surface-inset">
              <div className="kv-grid">
                <div className="kv-item">
                  <span className="kv-label">{t('Console account', '控制台账号')}</span>
                  <strong className="kv-value">{preview.email}</strong>
                </div>
                <div className="kv-item">
                  <span className="kv-label">{t('Granted scope', '授予权限范围')}</span>
                  <div className="tag-list">
                    {preview.instance_admin ? (
                      <StatusBadge tone="info" dot={false}>
                        {t('Instance administrator', '实例管理员')}
                      </StatusBadge>
                    ) : (
                      preview.projects.map(item => (
                        <span className="tag" key={item}>
                          {item}
                        </span>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {ready && (recovery || !preview?.existing) && (
            <Form
              zh={zh}
              fullWidth
              submit={
                recovery
                  ? t('Reset password', '重置密码')
                  : t('Accept administrator invitation', '接受管理员邀请')
              }
              action={async fields => {
                if (fields.password !== fields.confirm_password) {
                  throw new ApiError(400, 'password_mismatch');
                }
                await api(base + (recovery ? '/recovery' : '/admin-invite/accept'), {
                  token,
                  password: fields.password,
                });
                location.assign('/console');
              }}
            >
              <PasswordField
                name="password"
                label={t('New password', '新密码')}
                autoComplete="new-password"
                minLength={12}
                showMinLengthHint
                zh={zh}
              />
              <PasswordField
                name="confirm_password"
                label={t('Confirm password', '确认密码')}
                autoComplete="new-password"
                minLength={12}
                zh={zh}
              />
            </Form>
          )}

          {ready && preview?.existing && !account && (
            <>
              <PasskeyLogin base={base} zh={zh} done={loadAccount} />
              {hasPasskeySupport() && (
                <div className="or-divider">
                  <span>{t('or sign in with password', '或使用邮箱和密码登录')}</span>
                </div>
              )}
              <Form
                zh={zh}
                fullWidth
                submit={t('Sign in', '登录')}
                action={async fields => {
                  await api(base + '/login', fields);
                  await loadAccount();
                }}
              >
                <Field
                  name="email"
                  label={t('Email', '邮箱')}
                  type="email"
                  initial={preview.email}
                  autocomplete="username"
                />
                <PasswordField
                  name="password"
                  label={t('Password', '密码')}
                  autoComplete="current-password"
                  zh={zh}
                />
              </Form>
            </>
          )}

          {ready && preview?.existing && account && (
            <div className="form-stack">
              {account !== preview.email ? (
                <Callout tone="warning" role="alert">
                  {t(
                    `You are signed in as ${account}. Switch to ${preview.email} to accept this invitation.`,
                    `当前登录账号为 ${account}，请切换至 ${preview.email} 以接受此邀请。`,
                  )}
                </Callout>
              ) : confirmed ? (
                <Form
                  zh={zh}
                  fullWidth
                  submit={t('Accept administrator invitation', '接受管理员邀请')}
                  action={() =>
                    authenticatedAction(async () => {
                      await api(base + '/admin-invite/accept', { token });
                      location.assign('/console');
                    })
                  }
                />
              ) : (
                <>
                  <Callout tone="info">
                    {t(
                      `You are signed in as ${account}. Confirm your identity to accept this invitation.`,
                      `你已登录 ${account}，请确认身份以接受此邀请。`,
                    )}
                  </Callout>
                  <Form
                    zh={zh}
                    fullWidth
                    submit={t('Confirm password', '确认密码')}
                    action={fields =>
                      authenticatedAction(async () => {
                        await api(base + '/reauthenticate', fields);
                        setConfirmed(true);
                      })
                    }
                  >
                    <PasswordField
                      name="password"
                      label={t('Current password', '当前密码')}
                      autoComplete="current-password"
                      zh={zh}
                    />
                  </Form>
                  <ConfirmPasskey base={base} zh={zh} fullWidth done={() => setConfirmed(true)} />
                </>
              )}
              <Form
                zh={zh}
                variant="secondary"
                fullWidth
                submit={t('Switch console account', '切换控制台账号')}
                action={async () => {
                  await api(base + '/logout', {});
                  setAccount(undefined);
                  setConfirmed(false);
                }}
              />
            </div>
          )}

          <div style={{ textAlign: 'center' }}>
            <a href="/console" style={{ fontSize: 'var(--text-sm)' }}>
              {t('Back to console', '返回控制台')}
            </a>
          </div>
        </section>
      </main>
    </>
  );
}
