import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { McpConnections, McpConsent, type McpConnection } from './mcp';
import { AccountSecurity, hasPasskeySupport, PasskeyLogin } from './passkeys';
import { usePendingAuthorization } from './pending-authorization';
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
  message,
  PasswordField,
  StatusBadge,
  Topbar,
  useLanguage,
  useLinkToken,
} from './shared';

const base = '/api/project';
const invite = location.pathname === '/invite';
const recovery = location.pathname === '/recover';
const securityPage = location.pathname === '/account/security';
const account = location.pathname === '/account' || securityPage;
const params = new URLSearchParams(location.search);
const transaction = params.get('transaction');
const problem = params.get('problem');
const authorizationPath =
  location.pathname === '/login' && transaction && !problem
    ? base + '/authorization?transaction=' + encodeURIComponent(transaction)
    : undefined;

type Authorization = { email?: string; client: string } & (
  | { status: 'login' | 'denied' }
  | { status: 'ready'; review: string }
);
type Profile = { display_name: string | null; username: string | null; revision: string };
type Account = {
  id: string;
  email: string;
  profile: Profile;
  apps: { id: string; name: string; login_uri: string }[];
  connections: McpConnection[];
};

function appMonogram(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (Array.from(parts[0])[0] + Array.from(parts[1])[0]).toUpperCase();
  return Array.from(name.trim()).slice(0, 2).join('').toUpperCase() || 'A';
}

function safeHost(uri: string): string {
  try {
    return new URL(uri).host;
  } catch {
    return uri;
  }
}

function Auth() {
  const { lang, setLang, t, zh } = useLanguage();
  const token = useLinkToken();
  const [project, setProject] = useState('');
  const [pageReady, setReady] = useState(false);
  const [pageError, setError] = useState<unknown>();
  const [revokedPasskeys, setRevokedPasskeys] = useState(false);
  const [existingInviteMember, setExistingInviteMember] = useState(false);
  const [inviteGroups, setInviteGroups] = useState<string[]>([]);
  const [email, setEmail] = useState('');
  const pending = usePendingAuthorization<Authorization>(authorizationPath);
  const authorization = pending.request;
  const ready = authorizationPath ? Boolean(authorization) : pageReady;
  const error = authorizationPath ? pending.error : pageError;

  const [member, setMember] = useState<Account>();
  const [accountChanged, setAccountChanged] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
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

  async function readMember(expected?: string) {
    const version = ++memberVersion.current;
    try {
      const snapshot = await api<Account>(base + '/account');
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

  async function disconnectMember(accountId: string, id: string) {
    if (disconnectLock.current) return;
    disconnectLock.current = true;
    setDisconnecting(true);
    setAccountChanged(false);
    setError(undefined);
    const version = ++memberVersion.current;
    try {
      await api(base + '/mcp/connections', { id, account_id: accountId });
      if (version === memberVersion.current) await readMember(accountId);
    } catch (err) {
      if (version !== memberVersion.current) return;
      if (err instanceof ApiError && err.message === 'mcp_account_changed') {
        setAccountChanged(true);
        setMember(undefined);
        await readMember(accountId);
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
    if (authorizationPath) return;
    let current = true;
    setReady(false);
    setError(undefined);
    void init(base + '/csrf')
      .then(async name => {
        if (!current) return;
        setProject(name);
        if (invite) {
          const {
            email: invitedEmail,
            groups,
            existing,
          } = await api<{ email: string; groups: string[]; existing: boolean }>(base + '/invite', {
            token,
          });
          if (!current) return;
          setEmail(invitedEmail);
          setInviteGroups(groups);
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
        if (account) await readMember();
        if (!current) return;
        setReady(true);
      })
      .catch(err => {
        if (current) setError(err);
      });
    return () => {
      current = false;
      memberVersion.current++;
    };
  }, [token]);

  const complete = (result?: { review: string }) => {
    if (!authorizationPath || !transaction) location.assign('/account');
    else if (result?.review) {
      location.assign(
        '/oauth/continue?' + new URLSearchParams({ transaction, review: result.review }),
      );
    } else pending.refresh();
  };

  const projectName = pending.project || project;
  const failed = Boolean(problem) || pending.failed;
  const denied = authorization?.status === 'denied';

  // ======================== MEMBER PORTAL & SECURITY (/account, /account/security) ========================
  if (account) {
    const savedDisplayName = member?.profile.display_name?.trim() || '';
    const savedUsername = member?.profile.username?.trim() || '';
    const profileState: 'unset' | 'partial' | 'set' =
      !savedDisplayName && !savedUsername
        ? 'unset'
        : savedDisplayName && savedUsername
          ? 'set'
          : 'partial';

    return (
      <>
        <Topbar projectName={projectName || undefined} lang={lang} onLangChange={setLang} />
        <main className="portal-stage">
          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {message(error, zh)}
            </Callout>
          )}

          {!ready && !error && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">{t('Loading…', '加载中…')}</div>
            </div>
          )}

          {member && securityPage && (
            <>
              <div>
                <a href="/account" className="btn btn-ghost btn-sm">
                  ← {t('Back to your account', '返回账号')}
                </a>
              </div>
              <AccountSecurity base={base} zh={zh} />
            </>
          )}

          {member && !securityPage && (
            <>
              {/* 1. Member Identity Header */}
              <MemberIdentityHeader
                email={member.email}
                displayName={member.profile.display_name}
                username={member.profile.username}
                zh={zh}
                securityHref="/account/security"
                onSignOut={() => void handleSignOut()}
                signingOut={signingOut}
              />

              {/* 2. Your Applications */}
              <section className="card">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2>{t('Your applications', '你的应用')}</h2>
                    <p className="card-description">
                      {t(
                        'Websites assigned to your account on this project.',
                        '此项目中已分配给你账号的网站应用。',
                      )}
                    </p>
                  </div>
                </div>
                <div className="card-body">
                  {member.apps.length > 0 ? (
                    <div className="app-grid">
                      {member.apps.map(app => (
                        <a className="app-tile" key={app.id} href={app.login_uri}>
                          <span className="app-tile-icon" aria-hidden="true">
                            {appMonogram(app.name)}
                          </span>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <strong style={{ display: 'block', fontSize: '0.92rem' }}>
                              {app.name}
                            </strong>
                            <span
                              className="field-help mono truncate"
                              style={{ display: 'block', fontSize: 'var(--text-xs)' }}
                            >
                              {safeHost(app.login_uri)}
                            </span>
                          </div>
                          <Icon name="external" size={16} />
                        </a>
                      ))}
                    </div>
                  ) : (
                    <EmptyState
                      icon="apps"
                      title={t('No applications assigned yet', '尚未分配应用')}
                      description={t(
                        'There are no websites assigned to your account yet.',
                        '你的账号尚未获分配网站。',
                      )}
                    />
                  )}
                </div>
              </section>

              {/* 3. Optional Profile Card */}
              <section className="card">
                <div className="card-header">
                  <div className="card-header-copy">
                    <div className="item-row-title">
                      <h2>{t('Profile', '个人资料')}</h2>
                      {profileState === 'unset' ? (
                        <StatusBadge tone="neutral" dot={false}>
                          {t('Not set', '尚未设置')}
                        </StatusBadge>
                      ) : profileState === 'partial' ? (
                        <StatusBadge tone="info" dot={false}>
                          {t('Partially set', '已部分设置')}
                        </StatusBadge>
                      ) : (
                        <StatusBadge tone="success" dot={false}>
                          {t('Configured', '已设置')}
                        </StatusBadge>
                      )}
                    </div>
                    <p className="card-description">
                      {t(
                        'Shared with websites that request your profile. Your sign-in identity is always your email address.',
                        '仅在接入网站请求个人资料时共享。你的登录身份始终为邮箱地址。',
                      )}
                    </p>
                  </div>
                </div>
                <div className="card-body">
                  {profileState === 'unset' && (
                    <Callout
                      tone="info"
                      title={t('Profile details are optional', '个人资料为可选项')}
                    >
                      {t(
                        'Neither your display name nor username is set yet. Both fields can stay empty or be edited independently whenever you want.',
                        '显示名与用户名目前均未设置。两个字段可独立留空，也可随时按需填写。',
                      )}
                    </Callout>
                  )}

                  {Boolean(profileChanged) && (
                    <Callout tone="danger" role="alert">
                      {message(profileChanged, zh)}
                    </Callout>
                  )}

                  {profileSaved?.account === member.id &&
                    profileSaved.revision === member.profile.revision && (
                      <Callout tone="success" role="status">
                        {t('Profile saved.', '个人资料已保存。')}
                      </Callout>
                    )}

                  <Form
                    key={member.id + '/' + member.profile.revision}
                    zh={zh}
                    submit={t('Save profile', '保存个人资料')}
                    action={() => saveProfile(member)}
                  >
                    <MemberProfileFields
                      displayName={profileDisplayName}
                      username={profileUsername}
                      zh={zh}
                      onDisplayNameChange={setProfileDisplayName}
                      onUsernameChange={setProfileUsername}
                    />
                  </Form>
                </div>
              </section>

              {/* 4. Connected MCP Tools — STRICTLY HIDDEN when connections.length === 0 */}
              {accountChanged && (
                <Callout tone="warning" role="status">
                  {t(
                    'The signed-in account changed. Review its connections before making changes.',
                    '登录账号已切换。请核对当前账号的连接后再操作。',
                  )}
                </Callout>
              )}
              {member.connections.length > 0 && (
                <McpConnections
                  key={member.id}
                  zh={zh}
                  connections={member.connections}
                  disabled={disconnecting}
                  disconnect={id => disconnectMember(member.id, id)}
                />
              )}
            </>
          )}
        </main>
      </>
    );
  }

  // ======================== AUTH STAGE (/login, /invite, /recover) ========================
  const authHeading = failed
    ? t('Website sign-in unavailable', '无法登录网站')
    : denied
      ? t('Website access required', '需要网站访问权限')
      : invite
        ? projectName
          ? t(`Join ${projectName}`, `加入 ${projectName}`)
          : t('Join this project', '加入此项目')
        : recovery
          ? t('Reset your password', '重设密码')
          : authorization?.status === 'ready'
            ? t(`Continue to ${authorization.client}`, `继续前往 ${authorization.client}`)
            : authorization?.status === 'login'
              ? t(`Sign in to ${authorization.client}`, `登录以访问 ${authorization.client}`)
              : t('Sign in', '登录');

  return (
    <>
      <Topbar projectName={projectName || undefined} lang={lang} onLangChange={setLang} />
      <main className="auth-stage">
        <section className="auth-card">
          <div className="auth-header">
            {projectName && (
              <span className="auth-context-chip">
                <Icon name="globe" size={14} />
                {projectName}
              </span>
            )}
            <h1>{authHeading}</h1>
            {authorization?.status === 'login' && !failed && (
              <p className="card-description">
                {t(
                  `Sign in with your ${projectName || 'project'} account to continue to ${authorization.client}.`,
                  `使用你在 ${projectName || '本项目'} 的账号登录，以继续访问 ${authorization.client}。`,
                )}
              </p>
            )}
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {message(error, zh)}
            </Callout>
          )}

          {problem && (
            <Callout tone="danger" role="alert">
              {problem === 'invalid-request'
                ? t(
                    'This website sign-in request is invalid. Return to the website and start again.',
                    '此网站登录请求无效，请返回网站重新发起登录。',
                  )
                : t(
                    'This website sign-in request expired or was already used. Start again from the website.',
                    '此网站登录请求已过期或已使用，请从网站重新发起登录。',
                  )}
            </Callout>
          )}

          {failed && (
            <a className="btn btn-secondary btn-full" href="/account">
              {t('Go to your account', '前往账号页')}
            </a>
          )}

          {((!ready && !error && !failed) || pending.checking) && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">
                {authorizationPath
                  ? t('Checking sign-in…', '正在核验登录状态…')
                  : t('Loading…', '加载中…')}
              </div>
            </div>
          )}

          {Boolean(pending.error) && !pending.failed && (
            <button type="button" className="btn btn-secondary btn-full" onClick={pending.refresh}>
              <Icon name="refresh" size={16} />
              {t('Retry sign-in check', '重新核验登录状态')}
            </button>
          )}

          {/* ---------- MEMBER INVITE (/invite) ---------- */}
          {ready && invite && (
            <>
              <div className="surface-inset">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span className="kv-label">{t('Invited email', '受邀邮箱')}</span>
                    <strong className="kv-value">{email}</strong>
                  </div>
                  {inviteGroups.length > 0 && (
                    <div className="kv-item">
                      <span className="kv-label">{t('Initial groups', '初始用户组')}</span>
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

              {existingInviteMember && (
                <Callout tone="info" title={t('Use your existing account', '使用已有项目账号')}>
                  {t(
                    'Confirm your current password to accept with your existing project account.',
                    '请确认当前密码，使用已有的项目账号接受此邀请。',
                  )}
                </Callout>
              )}

              <Form
                zh={zh}
                fullWidth
                submit={t('Accept invitation', '接受邀请')}
                action={async fields => {
                  if (!existingInviteMember && fields.password !== fields.confirm_password) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await api(base + '/invite/accept', {
                    password: fields.password,
                    token,
                    existing: existingInviteMember,
                  });
                  location.assign('/account');
                }}
              >
                <PasswordField
                  name="password"
                  label={
                    existingInviteMember
                      ? t('Current password', '当前密码')
                      : t('New password', '新密码')
                  }
                  autoComplete={existingInviteMember ? 'current-password' : 'new-password'}
                  minLength={existingInviteMember ? undefined : 12}
                  showMinLengthHint={!existingInviteMember}
                  zh={zh}
                />
                {!existingInviteMember && (
                  <PasswordField
                    name="confirm_password"
                    label={t('Confirm password', '确认密码')}
                    autoComplete="new-password"
                    minLength={12}
                    zh={zh}
                  />
                )}
              </Form>

              {!existingInviteMember && (
                <p className="field-help" style={{ textAlign: 'center' }}>
                  {t(
                    'You will sign in with your email address. You can optionally add a display name or username in your account afterward.',
                    '之后请使用此邮箱登录；加入后可在账号页按需设置显示名或用户名。',
                  )}
                </p>
              )}
            </>
          )}

          {/* ---------- MEMBER PASSWORD RECOVERY (/recover) ---------- */}
          {ready && recovery && (
            <>
              <div className="surface-inset">
                <div className="kv-item">
                  <span className="kv-label">{t('Account', '恢复账号')}</span>
                  <strong className="kv-value">{email}</strong>
                </div>
              </div>

              <Callout
                tone={revokedPasskeys ? 'warning' : 'info'}
                title={
                  revokedPasskeys
                    ? t('Passkeys and sessions were revoked', '原有会话与通行密钥已吊销')
                    : t('Passkeys remain registered', '已登记的通行密钥仍保留')
                }
              >
                {revokedPasskeys
                  ? t(
                      'Existing sessions and passkeys are revoked. You can add a new passkey after resetting your password.',
                      '原有会话和通行密钥已吊销。重设密码后可添加新通行密钥。',
                    )
                  : t(
                      'Resetting your password signs out existing sessions and keeps registered passkeys.',
                      '重设密码会退出现有会话，并保留已登记的通行密钥。',
                    )}
              </Callout>

              <Form
                zh={zh}
                fullWidth
                submit={t('Reset password', '重设密码')}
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
                  label={t('New password', '新密码')}
                  autoComplete="new-password"
                  minLength={12}
                  showMinLengthHint
                  zh={zh}
                />
                <PasswordField
                  name="confirm_password"
                  label={t('Confirm new password', '确认新密码')}
                  autoComplete="new-password"
                  minLength={12}
                  zh={zh}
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
                  zh={zh}
                  disabled={pending.blocked}
                  canSubmit={pending.canSubmit}
                  done={complete}
                  websiteTransaction={authorizationPath ? (transaction ?? undefined) : undefined}
                />
                {hasPasskeySupport() && (
                  <div className="or-divider">
                    <span>{t('or sign in with password', '或使用邮箱和密码登录')}</span>
                  </div>
                )}
                <Form
                  zh={zh}
                  fullWidth
                  disabled={pending.blocked}
                  submit={t('Sign in', '登录')}
                  action={async fields => {
                    if (!pending.canSubmit()) return;
                    const result = await api<{ review: string } | undefined>(
                      base + '/login',
                      authorizationPath ? { ...fields, website_transaction: transaction } : fields,
                    );
                    complete(result);
                  }}
                >
                  <Field
                    name="email"
                    type="email"
                    label={t('Email', '邮箱')}
                    autocomplete="username"
                    placeholder="alex@example.org"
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

          {/* ---------- OIDC AUTHORIZATION STATES (READY / DENIED / RETURN) ---------- */}
          {ready && !failed && authorization && (
            <div className="btn-stack">
              {denied && (
                <Callout
                  tone="warning"
                  role="alert"
                  title={t('Access not assigned', '未分配访问权限')}
                >
                  {t('The account', '账号')} <strong>{authorization.email}</strong>{' '}
                  {t('does not have access to', '没有权限访问')}{' '}
                  <strong>{authorization.client}</strong>
                  {t('. Ask your project administrator for access.', '。请联系项目管理员开通权限。')}
                </Callout>
              )}

              {authorization.status === 'ready' && (
                <>
                  <div className="surface-inset">
                    <div className="kv-grid">
                      <div className="kv-item">
                        <span className="kv-label">{t('Signed-in account', '登录账号')}</span>
                        <strong className="kv-value">{authorization.email}</strong>
                      </div>
                      <div className="kv-item">
                        <span className="kv-label">{t('Destination website', '目标网站')}</span>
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
                    {t('Continue to website', '继续前往网站')}
                  </button>
                </>
              )}

              {authorization.status !== 'login' && (
                <Form
                  zh={zh}
                  variant="secondary"
                  fullWidth
                  disabled={pending.blocked}
                  submit={t('Switch account', '切换账号')}
                  action={async () => {
                    if (!pending.canSubmit()) return;
                    await api(base + '/logout', {});
                    pending.refresh();
                  }}
                />
              )}

              <Form
                zh={zh}
                variant="ghost"
                fullWidth
                disabled={pending.blocked}
                submit={t('Return to website', '返回网站')}
                action={async () => {
                  if (!pending.canSubmit()) return;
                  try {
                    const result = await api<{ location: string }>(
                      base + '/authorization/cancel',
                      { transaction },
                    );
                    location.assign(result.location);
                  } catch (err) {
                    if (err instanceof ApiError && err.message === 'invalid_authorization') {
                      pending.fail(err);
                    } else throw err;
                  }
                }}
              />
            </div>
          )}
        </section>
      </main>
    </>
  );
}

createRoot(document.getElementById('root')!).render(
  location.pathname === '/consent' ? <McpConsent /> : <Auth />,
);
