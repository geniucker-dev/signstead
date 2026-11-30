import { McpConnections, McpConsent, type McpConnection } from './mcp';
import { PasskeyLogin, AccountSecurity } from './passkeys';
import { usePendingAuthorization } from './pending-authorization';
import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api, ApiError, Brand, Field, Form, init, useLinkToken, message, useLanguage } from './shared';

const base = '/api/project';
const invite = location.pathname === '/invite';
const recovery = location.pathname === '/recover';
const securityPage = location.pathname === '/account/security';
const account = location.pathname === '/account' || securityPage;
const params = new URLSearchParams(location.search);
const transaction = params.get('transaction');
const problem = params.get('problem');
const authorizationPath = location.pathname === '/login' && transaction && !problem
  ? base + '/authorization?transaction=' + encodeURIComponent(transaction)
  : undefined;
type Authorization = {email?:string; client:string} & ({status:'login'|'denied'} | {status:'ready';review:string});
type Profile = {display_name:string;username:string;revision:string};
type Account = { id: string; email: string; profile: Profile; apps: { id: string; name: string; login_uri: string }[]; connections: McpConnection[] };

function Auth() {
  const { t, zh, switcher } = useLanguage();
  const token = useLinkToken();
  const [project, setProject] = useState('');
  const [pageReady, setReady] = useState(false);
  const [pageError, setError] = useState<unknown>();
  const [revokedPasskeys,setRevokedPasskeys] = useState(false);
  const [existingInviteMember,setExistingInviteMember]=useState(false);
  const [inviteGroups, setInviteGroups] = useState<string[]>([]);
  const [email, setEmail] = useState('');
  const pending = usePendingAuthorization<Authorization>(authorizationPath);
  const authorization = pending.request;
  const ready = authorizationPath ? Boolean(authorization) : pageReady;
  const error = authorizationPath ? pending.error : pageError;
  const [member, setMember] = useState<Account>();
  const [accountChanged, setAccountChanged] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [profileChanged,setProfileChanged]=useState<unknown>();
  const [profileSaved,setProfileSaved]=useState<{account:string;revision:string}>();
  const memberVersion = useRef(0);
  const disconnectLock = useRef(false);

  async function readMember(expected?: string) {
    const version = ++memberVersion.current;
    try {
      const snapshot = await api<Account>(base + '/account');
      if (version !== memberVersion.current) return;
      if (expected && snapshot.id !== expected) setAccountChanged(true);
      setMember(snapshot);
    } catch (error) {
      if (version !== memberVersion.current) return;
      if (error instanceof ApiError && error.status === 401) {
        setMember(undefined);
        location.replace('/login');
        return;
      }
      setError(error);
    }
  }

  async function saveProfile(account: Account,fields: Record<string,string>) {
    setProfileChanged(undefined);
    setProfileSaved(undefined);
    try {
      const updated=await api<Profile>(base+'/profile',{...fields,account_id:account.id,revision:account.profile.revision});
      setProfileSaved({account:account.id,revision:updated.revision});
    } catch (error) {
      if (!(error instanceof ApiError) || !['profile_account_changed','profile_changed','authentication_required'].includes(error.message)) throw error;
      setProfileChanged(error);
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
      await api(base + '/mcp/connections', {id, account_id: accountId});
      if (version === memberVersion.current) await readMember(accountId);
    } catch (error) {
      if (version !== memberVersion.current) return;
      if (error instanceof ApiError && error.message === 'mcp_account_changed') {
        setAccountChanged(true);
        setMember(undefined);
        await readMember(accountId);
      } else if (error instanceof ApiError && error.status === 401) {
        setMember(undefined);
        location.replace('/login');
      } else {
        throw error;
      }
    } finally {
      disconnectLock.current = false;
      setDisconnecting(false);
    }
  }
  useEffect(() => {
    if (authorizationPath) return;
    let current = true;
    setReady(false);
    setError(undefined);
    void init(base + '/csrf').then(async name => {
      if (!current) return;
      setProject(name);
      if (invite) {
        const {email,groups,existing} = await api<{email:string;groups:string[];existing:boolean}>(base + '/invite', {token});
        if (!current) return;
        setEmail(email);
        setInviteGroups(groups);
        setExistingInviteMember(existing);
      }
      if (recovery) {
        const result=await api<{email:string;revoke_passkeys:boolean}>(base+'/recover',{token});
        if (!current) return;
        setEmail(result.email);
        setRevokedPasskeys(result.revoke_passkeys);
      }
      if (account) await readMember();
      if (!current) return;
      setReady(true);
    }).catch(error => { if (current) setError(error); });
    return () => { current = false; memberVersion.current++; };
  }, [token]);
  const complete = (result?: {review:string}) => {
    if (!authorizationPath || !transaction) location.assign('/account');
    else if (result?.review) location.assign('/oauth/continue?' + new URLSearchParams({transaction,review:result.review}));
    else pending.refresh();
  };
  const failed = Boolean(problem) || pending.failed;
  const denied = authorization?.status === 'denied';
  return <>
    <header className="top"><Brand/>{switcher}</header>
    <main className="center"><section className="panel auth-panel">
      {(pending.project || project) && <p className="context">{pending.project || project}</p>}
      <h1>{failed ? t('Website sign-in unavailable','无法登录网站') : denied ? t('Website access required','需要网站访问权限') : invite ? t('Join this project','加入此项目') : recovery ? t('Reset your password','重设密码') : securityPage ? t('Account security','账号安全') : account ? t('Your account','你的账号') : t('Sign in','登录')}</h1>
      {Boolean(error) && <p className="error" role="alert">{message(error, zh)}</p>}
      {problem && <p role="alert">{problem === 'invalid-request'
        ? t('This website sign-in request is invalid. Return to the website and start again.', '此网站登录请求无效，请返回网站重新发起登录。')
        : t('This website sign-in request expired or was already used. Start again from the website.', '此网站登录请求已过期或已使用，请从网站重新发起登录。')}</p>}
      {failed && <a href="/account">{t('Go to your account','前往账号页')}</a>}
      {((!ready && !error && !failed) || pending.checking) && <p role="status">{authorizationPath
        ? t('Checking sign-in…','正在核验登录状态…') : t('Loading…','加载中…')}</p>}
      {Boolean(pending.error) && !pending.failed && <button type="button" onClick={pending.refresh}>
        {t('Retry sign-in check','重新核验登录状态')}
      </button>}
      {ready && invite && <>
        <p>{t('Invitation for','邀请对象')} <strong>{email}</strong></p>
        {inviteGroups.length > 0 && <p>{t('Initial groups','初始用户组')}{' · '}{inviteGroups.join(' · ')}</p>}
        {existingInviteMember && <p>{t('Confirm your current password to accept with your existing project account.',
          '请确认当前密码，使用已有的项目账号接受此邀请。')}</p>}
        <Form zh={zh} submit={t('Accept invitation','接受邀请')} action={async fields => {
          await api(base + '/invite/accept', { ...fields, token, existing:existingInviteMember }); location.assign('/account');
        }}>
          <Field name="password" label={existingInviteMember?t('Current password','当前密码'):t('New password','新密码')}
            type="password" autocomplete={existingInviteMember?'current-password':'new-password'} minLength={existingInviteMember?undefined:12}/>
        </Form>
      </>}
      {ready && recovery && <>
        <p>{email}</p>
        <p>{revokedPasskeys
          ? t('Existing sessions and passkeys are revoked. You can add a new passkey after resetting your password.',
              '原有会话和通行密钥已吊销。重设密码后可添加新通行密钥。')
          : t('Resetting your password signs out existing sessions and keeps registered passkeys.',
              '重设密码会退出现有会话，并保留已登记的通行密钥。')}</p>
        <Form zh={zh} submit={t('Reset password','重设密码')} action={async fields=>{
          await api(base+'/recover/finish',{token,password:fields.password});
          location.assign('/account');
        }}>
          <Field name="password" label={t('New password','新密码')} type="password" autocomplete="new-password" minLength={12}/>
        </Form>
      </>}
      {ready && !account && !invite && !recovery && !failed && (!authorization || authorization.status === 'login') && <>
      <PasskeyLogin base={base} zh={zh} disabled={pending.blocked} canSubmit={pending.canSubmit} done={complete}
        websiteTransaction={authorizationPath ? transaction ?? undefined : undefined}/>
      <Form zh={zh} disabled={pending.blocked} submit={t('Sign in','登录')} action={async fields => {
        if (!pending.canSubmit()) return;
        const result = await api<{review:string}|undefined>(base + '/login',
          authorizationPath ? {...fields,website_transaction:transaction} : fields);
        complete(result);
      }}>
        <Field name="email" type="email" label={t('Email','邮箱')} autocomplete="username"/>
        <Field name="password" type="password" label={t('Password','密码')} autocomplete="current-password"/>
      </Form></>}
      {ready && !failed && authorization && <>
        {denied && <p>{t('The account', '账号')} <strong>{authorization.email}</strong> {t('does not have access to', '没有权限访问')} <strong>{authorization.client}</strong>{t('. Ask your project administrator for access.', '。请联系项目管理员开通权限。')}</p>}
        {authorization.status === 'ready' && <>
          <p>{t('Signed-in account', '登录账号')} <strong>{authorization.email}</strong></p>
          <p>{t('Continue to', '继续前往')} <strong>{authorization.client}</strong></p>
        </>}
        {authorization.status === 'ready' && <button type="button" disabled={pending.blocked}
          onClick={() => { if (pending.canSubmit()) complete(authorization); }}>{t('Continue to website','继续前往网站')}</button>}
        {authorization.status !== 'login' && <Form zh={zh} secondary disabled={pending.blocked} submit={t('Switch account','切换账号')} action={async () => {
          if (!pending.canSubmit()) return;
          await api(base + '/logout', {});
          pending.refresh();
        }}/>}
        <Form zh={zh} secondary disabled={pending.blocked} submit={t('Return to website','返回网站')} action={async () => {
          if (!pending.canSubmit()) return;
          try {
            const result = await api<{location:string}>(base + '/authorization/cancel',{transaction});
            location.assign(result.location);
          } catch (error) {
            if (error instanceof ApiError && error.message === 'invalid_authorization') pending.fail(error);
            else throw error;
          }
        }}/>
      </>}
      {member && securityPage && <><a href="/account">{t('Back to your account','返回账号')}</a><AccountSecurity base={base} zh={zh}/></>}
      {member && !securityPage && <>
        <p>{member.email}</p>
        <h2>{t('Profile','个人资料')}</h2>
        <p>{t('Share these details with websites that request your profile. Sign in with your email.',
          '请求个人资料的网站可以读取这些信息。请继续使用邮箱登录。')}</p>
        {Boolean(profileChanged) && <p role="alert">{message(profileChanged,zh)}</p>}
        {profileSaved?.account===member.id&&profileSaved.revision===member.profile.revision &&
          <p role="status">{t('Profile saved.','个人资料已保存。')}</p>}
        <Form key={member.id+'/'+member.profile.revision} zh={zh} submit={t('Save profile','保存个人资料')}
          action={fields=>saveProfile(member,fields)}>
          <Field name="display_name" label={t('Display name','显示名')} initial={member.profile.display_name} maxLength={100}/>
          <Field name="username" label={t('Username','用户名')} initial={member.profile.username} minLength={3} maxLength={48}/>
          <p>{t('Use 3–48 letters, numbers, periods, underscores or hyphens. Start and end with a letter or number.',
            '使用 3–48 个英文字母、数字、句点、下划线或连字符，以字母或数字开头和结尾。')}</p>
        </Form>
        <p><a href="/account/security">{t('Account security','账号安全')}</a></p>
        <h2>{t('Assigned websites','已分配的网站')}</h2>
        {member.apps.length ? <ul className="rows">{member.apps.map(app => <li key={app.id}><a href={app.login_uri}>{app.name}</a></li>)}</ul>
          : <p>{t('There are no websites assigned to your account yet.','你的账号尚未获分配网站。')}</p>}
        {accountChanged && <p role="status">{t(
          'The signed-in account changed. Review its connections before making changes.',
          '登录账号已切换。请核对当前账号的连接后再操作。')}</p>}
        <McpConnections key={member.id} zh={zh} connections={member.connections} disabled={disconnecting}
          disconnect={id=>disconnectMember(member.id,id)}/>
        <Form zh={zh} secondary submit={t('Sign out of this project','退出此项目')} action={async () => {
          await api(base + '/logout', {}); location.assign('/login');
        }}/>
      </>}
    </section></main>
  </>;
}

createRoot(document.getElementById('root')!).render(location.pathname==='/consent'?<McpConsent/>:<Auth/>);
