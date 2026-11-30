import { ReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './console_delivery';
import { ConfirmPasskey, PasskeyLogin } from './passkeys';
import { useEffect, useRef, useState } from 'react';
import { api, ApiError, Brand, CopyCredential, Field, Form, init, message, useLanguage, useLinkToken } from './shared';

const base = '/api/console';
type Project = { id: string; name: string; host: string | null; state: string };
type Scope = { instance_admin: boolean; projects: string[] };
type Administrator = Scope & { id: string; email: string; disabled: boolean };
type Invitation = Scope & { id: string; email: string; expires_at: string };
type Directory = {
  users: Administrator[]; invites: Invitation[];
  events: { actor: string | null; action: string; target: string; at: string }[];
};

export function Administrators({ projects, zh, beginDelivery, isCurrentView, session, refreshScope }: {
  projects: Project[]; zh: boolean; beginDelivery: () => DeliveryAttempt | undefined; isCurrentView:()=>boolean;
  session: DeliverySession; refreshScope: () => Promise<(DeliverySession & {instance_admin:boolean}) | undefined>;
}) {
  const t = (en:string, cn:string) => zh ? cn : en;
  const [directory, setDirectory] = useState<Directory>();
  const [error, setError] = useState<unknown>();
  const [instance, setInstance] = useState(false);
  const [formVersion, setFormVersion] = useState(0);
  const [delivery, setDelivery] = useState<{attempt:DeliveryAttempt; email:string; scope:Scope; url?:string}>();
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
    try { return await action(); }
    catch (error) {
      if (!(error instanceof ApiError) || error.status !== 403 || error.message !== 'access_denied') throw error;
      const current = await refreshScope();
      if (current?.current_session_id === session.current_session_id && current.instance_admin) throw error;
    }
  }

  async function refresh(attempt?: DeliveryAttempt) {
    const request = ++directoryRequest.current;
    const isCurrent = () => directoryRequest.current === request && isCurrentView()
      && (!attempt || attempt.isCurrent());
    try {
      const current = await api<Directory>(base + '/administrators', undefined, {isCurrent});
      if (isCurrent()) setDirectory(current);
    } catch (error) {
      if (!isCurrent()) return;
      if (error instanceof ApiError && error.status === 403) {
        if (activeDelivery.current) endDelivery(activeDelivery.current);
        await refreshScope();
      }
      if (isCurrentView() && request === directoryRequest.current) setError(error);
    }
  }
  useEffect(() => { void refresh().catch(setError); }, []);
  const projectName = (id: string) => {
    const project = projects.find(project => project.id === id);
    return project ? (project.host ? `${project.name} (${project.host})` : project.name) : id;
  };
  const scopeLabel = (scope: Scope) => scope.instance_admin
    ? t('Instance administrator','实例管理员')
    : scope.projects.map(projectName).join(' · ') || t('No projects','无项目');
  async function change(id: string, operation: string, project_id?: string) {
    await inScope(() => api(base + '/administrators/' + id + '/access',{operation,project_id}));
    const scope = await refreshScope();
    if (scope?.current_session_id === session.current_session_id && scope.instance_admin) await refresh();
  }
  return <>
    <h1>{t('Administrators','管理员')}</h1>
    {Boolean(error) && <p role="alert">{message(error,zh)}</p>}
    <section className="panel">
      <h2>{t('Invite an administrator','邀请管理员')}</h2>
      <Form key={formVersion} zh={zh} submit={t('Create administrator invitation','创建管理员邀请')} action={async fields => {
        const scope = {
          instance_admin:instance,
          projects: instance ? [] : projects.filter(project => fields['delegate-'+project.id]==='on').map(project => project.id)
        };
        const attempt = beginDelivery();
        if (!attempt) return;
        activeDelivery.current = attempt;
        const pending = {attempt,email:fields['admin-email'].trim().toLowerCase(),scope};
        setDelivery(pending);
        try {
          const invitation = await api<{url:string}>(base+'/administrators/invite',{
            email:fields['admin-email'],instance_admin:scope.instance_admin,project_ids:scope.projects,
          },{deliverySession:session.current_session_id,isCurrent:attempt.isCurrent});
          if (!attempt.isCurrent()) return;
          setDelivery({...pending,url:invitation.url});
          setInstance(false);
          setFormVersion(version => version+1);
          void refresh(attempt).catch(error => {if (attempt.isCurrent()) setError(error);});
        } catch (error) {
          if (!endDelivery(attempt)) return;
          if (error instanceof ApiError && (error.message === 'security_session_changed' || error.status === 403)) {
            const current = await refreshScope();
            if (current?.current_session_id !== session.current_session_id || !current.instance_admin) return;
          }
          throw error;
        }
      }}>
        <Field name="admin-email" label={t('Administrator email','管理员邮箱')} type="email" autocomplete="email"/>
        <label className="check"><input type="checkbox" checked={instance} onChange={e => setInstance(e.target.checked)}/>
          {t('Grant instance administrator access','授予实例管理员权限')}
        </label>
        {!instance && <fieldset><legend>{t('Projects to delegate','委派项目')}</legend>
          {projects.filter(project => project.state!=='retired').map(project => (
            <label className="check" key={project.id}><input name={'delegate-'+project.id} type="checkbox"/>{projectName(project.id)}</label>
          ))}
        </fieldset>}
      </Form>
    </section>
    {directory && <>
      <section className="panel">
        <h2>{t('Console accounts','控制台账号')}</h2>
        <ul className="rows">{directory.users.map(user => <li key={user.id}>
          <h3>{user.email}</h3>
          <p>{user.disabled ? t('Disabled','已禁用') : t('Enabled','已启用')} · {scopeLabel(user)}</p>
          {user.instance_admin && <Form zh={zh} secondary submit={t('Remove instance access','撤销实例权限')}
            action={() => change(user.id,'remove_instance')}/>}
          <ul className="rows">{user.projects.map(id => <li className="assignment" key={id}>
            {projectName(id)}
            <Form zh={zh} secondary submit={t('Revoke project access','撤销项目权限')}
              action={() => change(user.id,'remove_project',id)}/>
          </li>)}</ul>
          <Form zh={zh} secondary submit={user.disabled ? t('Enable account','启用账号') : t('Disable account','禁用账号')}
            action={() => change(user.id,user.disabled?'enable':'disable')}/>
        </li>)}</ul>
      </section>
      <section className="panel">
        <h2>{t('Pending administrator invitations','待接受的管理员邀请')}</h2>
        {!directory.invites.length && <p>{t('No pending invitations.','暂无待接受的邀请。')}</p>}
        <ul className="rows">{directory.invites.map(invite => <li className="assignment" key={invite.id}>
          <div>{invite.email} · {scopeLabel(invite)} <time dateTime={invite.expires_at}>{new Date(invite.expires_at).toLocaleString(zh?'zh-CN':'en')}</time></div>
          <Form zh={zh} secondary submit={t('Revoke invitation','撤销邀请')} action={async () => {
            await inScope(() => api(base+'/administrators/invites/'+invite.id+'/revoke',{}));
            await refresh();
          }}/>
        </li>)}</ul>
      </section>
    </>}
    {delivery?.attempt.isCurrent() && <ReviewedDelivery key={delivery.attempt.id} path={base+'/administrators/delivery-status'} session={session}
      attempt={delivery.attempt} issued={Boolean(delivery.url)} zh={zh}
      title={t('Administrator invitation','管理员邀请')} lose={error => {
        if (!endDelivery(delivery.attempt)) return;
        setError(error);
        void refreshScope().catch(error => {if (isCurrentView()) setError(error);});
      }} close={() => {
        if (endDelivery(delivery.attempt) && delivery.url) void refresh().catch(setError);
      }}>
      {delivery.url && <>
        <p>{delivery.email} · {scopeLabel(delivery.scope)}</p>
        <p>{t('Send this single-use link privately. It expires in seven days.','请私下发送此单次链接，有效期为七天。')}</p>
        <CopyCredential value={delivery.url} label={t('Administrator invitation link','管理员邀请链接')} zh={zh}/>
      </>}
    </ReviewedDelivery>}
  </>;
}

type Preview = Scope & { email: string; existing: boolean };

export function AdministratorLink({ recovery }: {recovery:boolean}) {
  const { t, zh, switcher } = useLanguage();
  const token = useLinkToken();
  const [preview, setPreview] = useState<Preview>();
  const [revokePasskeys,setRevokePasskeys]=useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState<string>();
  const [account, setAccount] = useState<string>();
  const [confirmed, setConfirmed] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();
  async function loadAccount() {
    try { setAccount((await api<{email:string}>(base+'/projects')).email); }
    catch (error) { if (!(error instanceof ApiError) || error.status!==401) throw error; setAccount(undefined); }
  }
  useEffect(() => {
    let current = true;
    setError(undefined);
    setReady(false);
    setConfirmed(false);
    void (async () => {
      await init(base+'/csrf');
      if (recovery) {
        const result = await api<{email:string;revoke_passkeys:boolean}>(base+'/recovery/preview',{token});
        if (current) {
          setRecoveryEmail(result.email);
          setRevokePasskeys(result.revoke_passkeys);
        }
      } else {
        const result = await api<Preview>(base+'/admin-invite',{token});
        if (!current) return;
        setPreview(result);
        if (result.existing) await loadAccount();
      }
      if (current) setReady(true);
    })().catch(error => { if (current) setError(error); });
    return () => { current=false; };
  }, [token,recovery]);

  async function authenticatedAction(action: () => Promise<void>) {
    try { await action(); }
    catch (error) {
      if (error instanceof ApiError && error.message==='authentication_required') {
        setAccount(undefined);
        setConfirmed(false);
      }
      if (error instanceof ApiError && error.message==='recent_login_required') setConfirmed(false);
      throw error;
    }
  }

  const title = recovery ? t('Recover console access','恢复控制台访问') : t('Administrator invitation','管理员邀请');
  return <>
    <header className="top"><Brand/>{switcher}</header>
    <main className="center"><section className="panel auth-panel">
      <h1>{title}</h1>
      {Boolean(error) && <p role="alert">{message(error,zh)}</p>}
      {ready && recoveryEmail && <><p>{recoveryEmail}</p><p>{revokePasskeys
        ? t('Existing console sessions and passkeys are revoked.','现有控制台会话和通行密钥已吊销。')
        : t('This reset signs out existing console sessions and preserves registered passkeys.','此次重设会退出现有控制台会话，并保留已登记的通行密钥。')}</p></>}
      {ready && preview && <p>{preview.email} · {preview.instance_admin
        ? t('Instance administrator','实例管理员') : preview.projects.join(' · ')}</p>}
      {ready && (recovery || !preview?.existing) && <Form zh={zh} submit={recovery ? t('Reset password','重置密码') : t('Accept administrator invitation','接受管理员邀请')} action={async fields => {
        await api(base+(recovery?'/recovery':'/admin-invite/accept'),{token,password:fields.password});
        location.assign('/console');
      }}>
        <Field name="password" label={t('New password','新密码')} type="password" autocomplete="new-password" minLength={12}/>
      </Form>}
      {ready && preview?.existing && !account && <>
        <PasskeyLogin base={base} zh={zh} done={loadAccount}/>
        <Form zh={zh} submit={t('Sign in','登录')} action={async fields => {
        await api(base+'/login',fields); await loadAccount();
      }}>
        <Field name="email" label={t('Email','邮箱')} type="email" initial={preview.email} autocomplete="username"/>
        <Field name="password" label={t('Password','密码')} type="password" autocomplete="current-password"/>
      </Form></>}
      {ready && preview?.existing && account && <>
        {account !== preview.email ? <p role="alert">{t('Switch to the account on the invitation.','请切换至邀请指定的账号。')}</p>
          : confirmed ? <Form zh={zh} submit={t('Accept administrator invitation','接受管理员邀请')} action={() => authenticatedAction(async () => {
              await api(base+'/admin-invite/accept',{token}); location.assign('/console');
            })}/>
            : <><Form zh={zh} submit={t('Confirm password','确认密码')} action={fields => authenticatedAction(async () => {
                await api(base+'/reauthenticate',fields); setConfirmed(true);
              })}>
                <Field name="password" label={t('Current password','当前密码')} type="password" autocomplete="current-password"/>
              </Form>
              <ConfirmPasskey base={base} zh={zh} done={()=>setConfirmed(true)}/>
              </>}
        <Form zh={zh} secondary submit={t('Switch console account','切换控制台账号')} action={async () => {
          await api(base+'/logout',{}); setAccount(undefined); setConfirmed(false);
        }}/>
      </>}
      <p><a href="/console">{t('Back to console','返回控制台')}</a></p>
    </section></main>
  </>;
}
