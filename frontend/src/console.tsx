import { AuditPanel } from './audit';
import { SecretRotation, type SecretChange, type SecretState } from './secret_rotation';
import { McpAdmin, type McpConfiguration, type McpRegistration } from './mcp';
import { ConfirmPasskey, PasskeyLogin, AccountSecurity } from './passkeys';
import { DomainPanel, type DomainProject, type DomainRecord } from './console_domains';
import { ReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './console_delivery';
import { Administrators, AdministratorLink } from './console_administrators';
import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api, ApiError, Brand, CopyCredential, Field, Form, init, useLinkToken, message, useLanguage } from './shared';
import * as Label from '@radix-ui/react-label';

type Project = DomainProject;
type Member = { id: string; email: string; disabled: boolean };
type InviteStatus = 'pending' | 'accepted' | 'expired' | 'revoked' | 'replaced';
type Invitation = { id:string; email:string; status:InviteStatus; groups:string[]; expires_at:string };
type InviteLink = { email:string; url:string; expires_at:string };
type Client = SecretState & { redirect_uri: string; login_uri: string; token_auth_method: string; allow_no_pkce: boolean };
type Grant = { client_id: string; user_id: string };
type Group = { id: string; name: string; member_ids: string[] };
type GroupGrant = { client_id: string; group_id: string };
type AccessSource = Grant & { group_id: string | null };
type Details = { mcp:McpConfiguration; domain_record?:DomainRecord|null; project: Project; members: Member[]; invites:Invitation[]; clients: Client[]; grants: Grant[]; groups: Group[]; group_grants: GroupGrant[]; access: AccessSource[]; events: {actor: string | null; action: string; target: string; at: string}[] };
type Listing = DeliverySession & { projects: Project[]; hosts: string[]; instance_admin: boolean };
type Credential = { links:InviteLink[] } | { url: string; recovery?: boolean; revoke_passkeys?: boolean } | { id: string; secret: string; kind?:'website'|'mcp-resource'|'mcp-client'; token_endpoint_auth_method?:string; previous_secret_expires_at?:string };
type PendingDelivery = {
  attempt: DeliveryAttempt;
  session: DeliverySession;
  project: Project;
  target: string;
  credential?: Credential;
  groups?: string[];
};
type Section = 'overview'|'members'|'groups'|'websites'|'mcp'|'audit';
const instanceEventsPage = location.pathname === '/console/events';
const securityPage = location.pathname === '/console/security';
const claimPage = location.pathname.endsWith('/claim');
const base = '/api/console';

function Console() {
  const { t, zh, switcher } = useLanguage();
  const claimToken = useLinkToken();
  const consoleHome=instanceEventsPage?'/console/events':securityPage?'/console/security':'/console';
  const [listing, setListing] = useState<Listing>();
  const [inviteFormVersion, setInviteFormVersion] = useState(0);
  const inviteRequest = useRef<{fingerprint:string;id:string}|undefined>(undefined);
  const [recoveryFormVersions, setRecoveryFormVersions] = useState<Record<string, number>>({});
  const [websiteFormVersion, setWebsiteFormVersion] = useState(0);
  const [tokenAuthMethod, setTokenAuthMethod] = useState('client_secret_basic');
  const [reauthenticate, setReauthenticate] = useState(false);
  const [reauthenticated, setReauthenticated] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();
  const [details, setDetails] = useState<Details>();
  const [section, setSection] = useState<Section>('overview');
  const [delivery, setDelivery] = useState<PendingDelivery>();
  const deliveryInProgress = useRef<{project?:string}>(undefined);
  const deliverySequence = useRef(0);
  const [adminDelivery, setAdminDelivery] = useState(false);
  const view = useRef(0);
  const authEpoch = useRef(0);
  const authenticatedSession = useRef<string | undefined>(undefined);
  const detailsRequest = useRef(0);
  const scopeRequest = useRef(0);
  const selectedProject = useRef('');
  const [refreshing, setRefreshing] = useState(false);
  const [recordStatus, setRecordStatus] = useState<'checking'|'ready'|'unavailable'>('checking');
  const [selected, setSelected] = useState('');
  const [showAdministrators, setShowAdministrators] = useState(false);
  const path = `${base}/projects/${selected}`;

  function clearContext() {
    authEpoch.current++;
    view.current++;
    selectedProject.current = '';
    setSelected('');
    setDetails(undefined);
    setRefreshing(false);
    setSection('overview');
    setShowAdministrators(false);
    closeDelivery();
    setReauthenticate(false);
    setReauthenticated(false);
  }

  async function refreshList() {
    const epoch = authEpoch.current;
    const request = ++scopeRequest.current;
    const isCurrent = () => authEpoch.current === epoch && request === scopeRequest.current;
    let updated: Listing;
    try {
      updated = await api<Listing>(base + '/projects', undefined, {isCurrent});
    } catch (error) {
      if (!isCurrent()) return;
      throw error;
    }
    if (!isCurrent()) return;
    if (authenticatedSession.current !== updated.current_session_id) {
      clearContext();
      authenticatedSession.current = updated.current_session_id;
      setError(undefined);
    }
    if (!updated.instance_admin) {
      setShowAdministrators(false);
      if (deliveryInProgress.current && !deliveryInProgress.current.project) closeDelivery();
    }
    const lostProject = selectedProject.current &&
      !updated.projects.some(project => project.id === selectedProject.current);
    if (lostProject) {
      clearContext();
      setError(new ApiError(404, 'not_found'));
    }
    setListing(updated);
    return updated;
  }
  useEffect(() => {
    void init(base + '/csrf').then(async () => {
      if (!claimPage) {
        try { await refreshList(); }
        catch (e) { if (!(e instanceof ApiError) || e.status !== 401) throw e; }
      }
      setReady(true);
    }).catch(setError);
  }, []);
  useEffect(() => {
    function authRequired(event: Event) {
      const code = (event as CustomEvent<string>).detail;
      if (code === 'recent_login_required' && listing && !securityPage) {
        setReauthenticated(false);
        setReauthenticate(true);
      } else if (code === 'authentication_required' && listing) {
        authenticatedSession.current = undefined;
        clearContext();
        setListing(undefined);
        setError(new ApiError(401, code));
      }
    }
    window.addEventListener('signstead-console-auth', authRequired);
    return () => window.removeEventListener('signstead-console-auth', authRequired);
  }, [listing]);

  function selectProject(id: string) {
    if (deliveryInProgress.current) return;
    view.current++;
    if (id === selectedProject.current) return;
    selectedProject.current = id;
    setDetails(undefined);
    setError(undefined);
    setReauthenticated(false);
    setTokenAuthMethod('client_secret_basic');
    setSection('overview');
    setSelected(id);
    setShowAdministrators(false);
    setRefreshing(false);
  }

  async function refreshDetails(projectPath: string, projectView: number) {
    if (view.current !== projectView) return;
    const request = ++detailsRequest.current;
    const isCurrent = () => view.current === projectView && detailsRequest.current === request;
    setRecordStatus('checking');
    try {
      const result = await api<Details>(projectPath, undefined, {isCurrent});
      if (isCurrent()) {
        if (result.project.state !== 'active' && deliveryInProgress.current?.project === result.project.id) {
          closeDelivery();
          setError(new ApiError(409,'delivery_project_inactive'));
        }
        setDetails(result);
        setRecordStatus('ready');
      }
    } catch (error) {
      if (isCurrent()) {
        if (error instanceof ApiError && [403,404].includes(error.status)
          && deliveryInProgress.current?.project === selectedProject.current) closeDelivery();
        setRecordStatus('unavailable');
        throw error;
      }
    }
  }

  async function projectError(error: unknown, projectView: number) {
    if (view.current !== projectView) return;
    if (!(error instanceof ApiError)) return;
    if (error.message === 'invite_status_changed' || error.message === 'secret_rotation_changed') {
      report(projectView,error);
    }
    if (error.status === 404 || error.message === 'access_denied') await refreshList();
    if (['invite_batch_already_sent','invite_already_pending','invite_status_changed','secret_rotation_changed'].includes(error.message)) {
      await refreshDetails(path,projectView);
    }
    if (['project_state_changed','domain_proposal_changed','domain_check_changed','domain_check_expired'].includes(error.message)) {
      await refreshList();
      await refreshDetails(path, projectView);
      report(projectView,error);
    }
  }

  function report(viewAtStart: number, error: unknown) {
    if (view.current === viewAtStart) setError(error);
  }

  function clearError(code: string) {
    setError((error: unknown) => error instanceof ApiError && error.message === code ? undefined : error);
  }

  useEffect(() => {
    if (!selected) return;
    const projectView = view.current;
    setRefreshing(true);
    void refreshDetails(path, projectView).catch(async error => {
      try {
        await projectError(error, projectView);
        report(projectView, error);
      } catch (refreshError) {
        report(projectView, refreshError);
      }
    }).finally(() => {
      if (view.current === projectView) setRefreshing(false);
    });
  }, [path, selected]);

  function refreshOverview() {
    if (!selected || selectedProject.current !== selected) return;
    const projectView=view.current;
    void refreshDetails(path,projectView).catch(async error=>{
      try { await projectError(error,projectView); report(projectView,error); }
      catch (refreshError) { report(projectView,refreshError); }
    });
  }

  const hasProjectDelivery=Boolean(delivery);
  useEffect(()=>{
    if (!selected || (section!=='overview' && !hasProjectDelivery)) return;
    const visible=()=>{if (!document.hidden && hasProjectDelivery) refreshOverview();};
    window.addEventListener('focus',refreshOverview);
    document.addEventListener('visibilitychange',visible);
    return ()=>{
      window.removeEventListener('focus',refreshOverview);
      document.removeEventListener('visibilitychange',visible);
    };
  },[path,selected,section,hasProjectDelivery]);

  async function changeProject<T = void>(action: string, body: unknown): Promise<T> {
    const projectView = view.current;
    try {
      const result = await api<T>(path + action, body);
      if (view.current === projectView) {
        if (action === '/draft/cancel') selectProject('');
        if (action === '/secrets') clearError('secret_rotation_changed');
        await refreshList();
      }
      await refreshDetails(path, projectView);
      return result;
    } catch (error) {
      await projectError(error, projectView);
      throw error;
    }
  }

  function changeSecret(project: Project, target: string, body: SecretChange) {
    return body.operation === 'revoke_previous'
      ? changeProject('/secrets', body)
      : prepareDelivery(project, target, '/secrets', body);
  }

  async function openAdministrators() {
    selectProject('');
    setShowAdministrators(false);
    setError(undefined);
    const startingView = view.current;
    try {
      const current = await refreshList();
      if (view.current === startingView && current?.instance_admin) setShowAdministrators(true);
    } catch (error) {
      report(startingView, error);
    }
  }

  function closeDelivery() {
    deliveryInProgress.current = undefined;
    setDelivery(undefined);
    setAdminDelivery(false);
  }

  function beginDelivery(project?: string): DeliveryAttempt | undefined {
    if (deliveryInProgress.current) return;
    const operation = {project};
    deliveryInProgress.current = operation;
    if (!project) setAdminDelivery(true);
    const isCurrent = () => deliveryInProgress.current === operation;
    return {id:++deliverySequence.current,isCurrent,close:()=>{if (isCurrent()) closeDelivery();}};
  }

  async function prepareDelivery(project: Project, target: string, action: '/invite' | '/invite/resend' | '/clients' | '/recover' | '/secrets' | McpRegistration, body: unknown, groups?: string[]) {
    if (!listing) return;
    const attempt = beginDelivery(project.id);
    if (!attempt) return;
    const session = {email:listing.email,current_session_id:listing.current_session_id};
    const pending = {project, target, groups, session, attempt};
    const projectView = view.current;
    setDelivery(pending);
    let credential: Credential;
    try {
      credential = await api<Credential>(`${base}/projects/${project.id}${action}`, body,
        {deliverySession:session.current_session_id,isCurrent:attempt.isCurrent});
    } catch (error) {
      if (!attempt.isCurrent()) return;
      attempt.close();
      if (error instanceof ApiError && error.message === 'security_session_changed') await refreshList();
      await projectError(error, projectView);
      throw error;
    }
    if (!attempt.isCurrent()) return;
    if (action === '/invite/resend') clearError('invite_status_changed');
    if (action === '/secrets') clearError('secret_rotation_changed');
    setDelivery({...pending, credential});
    if (action === '/clients') {
      setTokenAuthMethod('client_secret_basic');
      setWebsiteFormVersion(version => version + 1);
    } else if (action === '/invite') {
      inviteRequest.current=undefined;
      setInviteFormVersion(version => version + 1);
    } else if (action === '/recover') {
      const key = project.id + '/' + target;
      setRecoveryFormVersions(versions => ({...versions, [key]: (versions[key] ?? 0) + 1}));
    }
    if (action === '/clients' || action === '/secrets' || action.startsWith('/mcp/') || action.startsWith('/invite')) {
      void refreshDetails(path, projectView).catch(async error => {
        report(projectView,error);
        try { await projectError(error,projectView); }
        catch (refreshError) { report(projectView,refreshError); }
      });
    }
  }

  function loseDelivery(error: unknown) {
    closeDelivery();
    setError(error);
    void refreshList().catch(setError);
  }

  const renderedView = view.current;
  const isCurrentView = () => view.current === renderedView;
  const stateLabel = (state: Project['state']) => ({
    draft: t('Draft','草稿'), active: t('Active','已激活'), suspended: t('Paused','已暂停'), retired: t('Retired','已退役')
  })[state];
  const options = listing?.hosts.filter(host => !listing.projects.some(project => project.host === host && (project.state !== 'draft' || project.domain_live)));
  const project = details?.project;
  const credential = delivery?.credential;
  const nav: [Section, string][] = [
    ['overview', t('Overview','总览')], ['members', t('Members & invites','成员与邀请')],
    ['groups', t('Groups','用户组')], ['mcp',t('MCP resources','MCP 资源')], ['websites', t('Applications','应用')], ['audit', t('Audit','审计')]
  ];

  return <>
    <header className="top"><Brand/><div className="top-actions">{!securityPage && listing?.email && <span>{listing.email}</span>}{switcher}
      {listing && <Form zh={zh} secondary disabled={Boolean(delivery) || adminDelivery} submit={t('Sign out','退出')} action={async () => {
        if (deliveryInProgress.current) return;
        await api(base + '/logout', {}); location.assign('/console');
      }}/>}</div>
    </header>
    {Boolean(error) && <p className="banner error" role="alert">{message(error, zh)}</p>}
    {!ready && !error && <main className="center"><p role="status">{t('Loading…','加载中…')}</p></main>}
    {ready && !listing && <main className="center"><section className="panel auth-panel">
      <h1>{claimPage ? t('Claim Signstead','认领 Signstead') : t('Sign in to the console','登录管理控制台')}</h1>
      {!claimPage && <PasskeyLogin base={base} zh={zh} done={()=>location.assign(consoleHome)}/>}
      <Form zh={zh} submit={claimPage ? t('Create administrator','创建管理员') : t('Sign in','登录')}
        action={async fields => {
          if (claimPage) {
            if (fields.password !== fields.confirm_password) throw new ApiError(400, 'password_mismatch');
            await api(base + '/claim', {email: fields.email, password: fields.password, token: claimToken});
          } else {
            await api(base + '/login', fields);
          }
          location.assign(consoleHome);
        }}>
        <Field name="email" type="email" label={t('Email','邮箱')} autocomplete="username"/>
        <Field name="password" type="password" label={t('Password','密码')}
          autocomplete={claimPage ? 'new-password' : 'current-password'} minLength={claimPage ? 12 : undefined}/>
        {claimPage && <Field name="confirm_password" type="password" label={t('Confirm password','确认密码')}
          autocomplete="new-password"/>}
      </Form>
    </section></main>}
    {listing && securityPage && <main className="center"><section className="panel auth-panel">
      <h1>{t('Account security','账号安全')}</h1>
      <a href="/console">{t('Back to projects','返回项目')}</a>
      <AccountSecurity key={listing.email} base={base} zh={zh}/>
    </section></main>}
    {listing && !securityPage && reauthenticate && <section className="panel">
      <h2>{t('Confirm your password','确认密码')}</h2>
      <p>{t('Confirm your password to continue with this change.','请确认密码后继续此操作。')}</p>
      <Form zh={zh} submit={t('Confirm password','确认密码')} action={async fields => {
        await api(base + '/reauthenticate', {password:fields['reauth-password']});
        setReauthenticate(false);
        setReauthenticated(true);
        window.dispatchEvent(new Event('signstead-console-reauthenticated'));
      }}>
        <Field name="reauth-password" type="password" label={t('Current password','当前密码')} autocomplete="current-password"/>
      </Form>
      <ConfirmPasskey base={base} zh={zh} done={()=>{
        setReauthenticate(false);
        setReauthenticated(true);
        window.dispatchEvent(new Event('signstead-console-reauthenticated'));
      }}/>
    </section>}
    {listing && reauthenticated && <p className="banner" role="status">{t('Password confirmed. Retry the change.','密码已确认，请重试操作。')}</p>}
    {listing && instanceEventsPage && <main className="center">
      <a href="/console">{t('Back to the console','返回控制台')}</a>
      <h1>{t('Instance events','实例事件')}</h1>
      {listing.instance_admin ? <AuditPanel path={base+'/audit'} zh={zh}/> : <p role="alert">{t('Access denied.','无权访问。')}</p>}
    </main>}
    {listing && !securityPage && !instanceEventsPage && <div className="workspace">
      <aside>
        <nav aria-label={t('Console navigation','控制台导航')}>
          {!(delivery || adminDelivery) && <a className="nav-button" href="/console/security">{t('Account security','账号安全')}</a>}
          <button className="nav-button" aria-current={!selected && !showAdministrators ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => {
            if (deliveryInProgress.current) return;
            setShowAdministrators(false);
            selectProject('');
            const startingView = view.current;
            void refreshList().catch(error => report(startingView, error));
          }}>{t('Projects','项目')}</button>
          {listing.instance_admin && <button className="nav-button" aria-current={showAdministrators ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => {
            if (deliveryInProgress.current) return;
            void openAdministrators();
          }}>{t('Administrators','管理员')}</button>}
          {listing.instance_admin && !(delivery || adminDelivery) && <a className="nav-button" href="/console/events">{t('Instance events','实例事件')}</a>}
          {selected && <>
            <Label.Root htmlFor="project-switch" className="nav-heading">{t('Current project','当前项目')}</Label.Root>
            <select id="project-switch" value={selected} disabled={Boolean(delivery) || adminDelivery} onChange={e => selectProject(e.target.value)}>
              {listing.projects.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
            </select>
            {nav.map(([key, label]) => <button className="nav-button" key={key} aria-current={section === key ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => {
              if (deliveryInProgress.current) return;
              if (key==='overview') refreshOverview();
              setSection(key);
            }}>{label}</button>)}
          </>}
        </nav>
      </aside>
      <main className="content">
        {showAdministrators && listing.instance_admin && <Administrators projects={listing.projects} zh={zh} beginDelivery={beginDelivery} isCurrentView={isCurrentView} session={listing} refreshScope={refreshList}/>}
        {!selected && (!showAdministrators || !listing.instance_admin) && <>
          <h1>{t('Projects','项目')}</h1>
          <section className="panel">
            {listing.projects.length ? <table><thead><tr><th>{t('Project','项目')}</th><th>{t('Login host','登录域名')}</th><th>{t('Status','状态')}</th></tr></thead>
              <tbody>{listing.projects.map(item => <tr key={item.id}>
                <td><button className="text-button" onClick={() => selectProject(item.id)}>{item.name}</button></td>
                <td>{item.host ?? item.candidate_host ?? '—'}</td><td>{stateLabel(item.state)}</td>
              </tr>)}</tbody></table> : <p>{t('No projects yet.','尚无项目。')}</p>}
          </section>
          {listing.instance_admin && <section className="panel">
            <h2>{t('Create a personal project','创建个人项目')}</h2>
            <Form zh={zh} submit={t('Create project','创建项目')} action={async fields => {
              const {id} = await api<{id:string}>(base + '/projects', {name:fields.name,host:fields.custom_host.trim() || fields.host});
              await refreshList(); selectProject(id);
            }}>
              <Field name="name" label={t('Project name','项目名称')}/>
              <div className="field"><Label.Root htmlFor="host">{t('Reserved login host','预留登录域名')}</Label.Root>
                <select name="host" id="host" defaultValue={options?.[0] ?? ''}>
                  <option value="">{t('Choose later or enter your own host','稍后选择或填写自有域名')}</option>
                  {options?.map(host => <option key={host}>{host}</option>)}
                </select>
              </div>
              <div className="field"><Label.Root htmlFor="custom_host">{t('Custom login host (optional)','自有登录域名（可选）')}</Label.Root>
                <input id="custom_host" name="custom_host" placeholder="login.example.org"/>
              </div>
            </Form>
          </section>}
        </>}
        {selected && refreshing && <p role="status">{t('Loading…','加载中…')}</p>}
        {details && project?.id === selected && <>
          <div className="page-heading"><div><p className="context">{project.name}</p><h1>{nav.find(([key]) => key === section)?.[1]}</h1></div>
            <span className="state">{stateLabel(project.state)}</span></div>
          {section === 'overview' && <>
            <DomainPanel key={project.id} project={project} instance={listing.instance_admin} zh={zh} change={changeProject}
              websites={details.clients.map(client => client.name)} record={recordStatus==='ready'?details.domain_record:undefined}
              recordStatus={recordStatus} refresh={refreshOverview}/>
            {project.state !== 'retired' && listing.instance_admin && <section className="panel">
              <h2>{project.state === 'draft' ? t('Release draft','取消草稿') : t('Retire login domain','退役登录域名')}</h2>
              {project.state !== 'draft' && <p>{t('Retirement is permanent. It revokes Signstead sessions and shuts down the project login domain. Existing website sessions are managed by each website.', '退役不可逆，将吊销 Signstead 会话并关闭项目登录域名。现有网站会话由各网站自行管理。')}</p>}
              <Form key={project.state} zh={zh} secondary submit={project.state === 'draft' ? t('Release draft','取消草稿') : t('Permanently retire project','永久退役项目')}
                action={() => project.state === 'draft' ? changeProject('/draft/cancel',{}) :
                  changeProject('/retire',{expected_state:project.state})}><label className="check"><input required type="checkbox"/>{t('Confirm this change','确认此变更')}</label></Form>
            </section>}
          </>}
          {section === 'members' && <>
            <section className="panel"><h2>{t('Members','成员')}</h2>
              {!details.members.length && <p>{t('No members yet.','尚无成员。')}</p>}
              <ul className="rows">{details.members.map(member => <li key={member.id}>
                <span>{member.email}</span>
                {details.groups.filter(group => group.member_ids.includes(member.id)).map(group => (
                  <span className="member-group" key={group.id}> · {group.name}</span>
                ))}
                {member.disabled && <span className="member-group"> · {t('Disabled','已禁用')}</span>}
                {project.state === 'active' && !member.disabled && <details>
                  <summary>{t('Recover account','恢复账号')}</summary>
                  <p>{t('Verify the member’s identity before sending a recovery link privately.',
                    '请先核实成员身份，再私下发送恢复链接。')}</p>
                  <Form key={recoveryFormVersions[project.id + '/' + member.email] ?? 0}
                    zh={zh} secondary submit={t('Create recovery link','创建恢复链接')} action={fields=>
                    prepareDelivery(project,member.email,'/recover',{user:member.id,revoke_passkeys:fields.revocation==='on'})}>
                    <label className="check"><input type="checkbox" name="revocation"/>
                      {t('Revoke existing passkeys and sessions now','立即吊销现有通行密钥及会话')}
                    </label>
                  </Form>
                </details>}
                {project.state === 'active' && <details key={String(member.disabled)}>
                  <summary>{t('Membership status','成员状态')}</summary>
                  <p>{member.disabled
                    ? t('Restores sign-in and existing assignments. The member must sign in and reconnect again.',
                      '恢复登录及原有准入。该成员需要重新登录并重新连接应用。')
                    : t('Ends Signstead sessions, pending requests tied to this member, and website and MCP credentials. Keeps the account, passkeys and assignments. Websites manage sessions they already created.',
                      '结束该成员的 Signstead 会话、关联的待处理请求及网站和 MCP 凭据。保留账号、通行密钥与准入。网站已创建的本地会话由网站管理。')}</p>
                  <Form zh={zh} secondary submit={member.disabled?t('Enable member','启用成员'):t('Disable member','禁用成员')}
                    action={()=>changeProject('/member/status',{id:member.id,disabled:!member.disabled})}>
                    <label className="check"><input type="checkbox" required/>{t('Confirm membership change','确认变更成员状态')}</label>
                  </Form>
                </details>}
              </li>)}</ul>
            </section>
            {project.state === 'active' && <section className="panel"><h2>{t('Invite members','邀请成员')}</h2>
              <Form key={inviteFormVersion} zh={zh} submit={t('Create invitation','创建邀请')} action={fields => {
                const groups = details.groups.filter(group => fields['group-' + group.id] === 'on');
                const emails=fields.email.split(/[\n,]/).map(email=>email.trim().toLowerCase()).filter(Boolean);
                const request={emails,group_ids:groups.map(group=>group.id),days:Number(fields.days)};
                const fingerprint=JSON.stringify([project.id,request]);
                if (inviteRequest.current?.fingerprint!==fingerprint) {
                  inviteRequest.current={fingerprint,id:crypto.randomUUID()};
                }
                return prepareDelivery(project,emails.length===1?emails[0]:t('Multiple recipients','多个收件人'),'/invite',
                  {...request,request_id:inviteRequest.current.id},groups.map(group=>group.name));
              }}>
                <label className="field">{t('Member email','成员邮箱')}
                  <textarea name="email" defaultValue={listing.email} rows={3} required maxLength={13000}
                    aria-describedby="member-email-help"/>
                </label>
                <p id="member-email-help">{t('Enter up to 50 emails, one per line or separated by commas. Invalid or duplicate addresses stop the whole batch. Use the invitation list to replace an existing link.',
                  '最多输入 50 个邮箱，每行一个或用逗号分隔。存在无效或重复邮箱时，整批不会签发。请在邀请列表中替换已有链接。')}</p>
                <label className="field">{t('Invitation validity','邀请有效期')}
                  <select name="days" defaultValue="7">{[1,3,7,14,30].map(days=>
                    <option key={days} value={days}>{zh?days+' 天':days===1?'1 day':days+' days'}</option>)}</select>
                </label>
                {details.groups.length > 0 && <fieldset>
                  <legend>{t('Initial groups (optional)','初始用户组（可选）')}</legend>
                  {details.groups.map(group => <label className="check" key={group.id}>
                    <input type="checkbox" name={'group-' + group.id}/>{group.name}
                  </label>)}
                </fieldset>}
              </Form>
            </section>}
            <section className="panel"><h2>{t('Invitation history','邀请记录')}</h2>
              {!details.invites.length && <p>{t('No invitations yet.','尚无邀请。')}</p>}
              <ul className="rows">{details.invites.map(invite=>{
                const status={pending:t('Pending','待接受'),accepted:t('Accepted','已接受'),expired:t('Expired','已过期'),
                  revoked:t('Revoked','已撤销'),replaced:t('Replaced or closed','已替换或关闭')};
                const canResend=project.state==='active' && ['pending','expired','revoked'].includes(invite.status)
                  && !details.members.some(member=>member.email===invite.email && member.disabled);
                return <li key={invite.id} aria-label={invite.email+' '+status[invite.status]}>
                  <strong>{invite.email}</strong> · {status[invite.status]} · <time dateTime={invite.expires_at}>
                    {new Date(invite.expires_at).toLocaleString(zh?'zh-CN':'en')}</time>
                  {invite.groups.length>0 && <p>{invite.groups.join(' · ')}</p>}
                  {project.state==='active' && invite.status==='pending' && <Form zh={zh} secondary
                    submit={t('Revoke invitation','撤销邀请')} action={()=>changeProject('/invite/revoke',{id:invite.id})}/>}
                  {canResend && <Form key={invite.status} zh={zh} secondary submit={t('Resend invitation','重新签发邀请')}
                    action={()=>prepareDelivery(project,invite.email,'/invite/resend',{id:invite.id,expected_status:invite.status},invite.groups)}>
                    <label className="check"><input required type="checkbox"/>{t('Replace the old link','替换旧链接')}</label>
                  </Form>}
                </li>;
              })}</ul>
            </section>
          </>}
          {section === 'groups' && <>
            {project.state === 'active' && <section className="panel">
              <h2>{t('Create a group','创建用户组')}</h2>
              <Form zh={zh} submit={t('Create group','创建用户组')} action={fields => changeProject('/groups', {name:fields['group-name']})}>
                <Field name="group-name" label={t('Group name','组名称')}/>
              </Form>
            </section>}
            {!details.groups.length && <section className="panel"><p>{t('No groups yet.','尚无用户组。')}</p></section>}
            {details.groups.map(group => {
              const path = '/groups/' + group.id;
              const available = details.members.filter(member => !group.member_ids.includes(member.id));
              return <section className="panel" aria-label={group.name} key={group.id}>
                <h2>{group.name}</h2>
                {project.state === 'active' && <Form zh={zh} secondary submit={t('Rename group','重命名用户组')}
                  action={fields => changeProject(path + '/rename', {name: fields['name-' + group.id]})}>
                  <Field key={group.name} name={'name-' + group.id} label={t('Group name','组名称')} initial={group.name}/>
                </Form>}
                <h3>{t('Group members','组成员')}</h3>
                {!group.member_ids.length && <p>{t('No members in this group.','此组暂无成员。')}</p>}
                <ul className="rows">{details.members.filter(member => group.member_ids.includes(member.id))
                  .map(member => <li className="assignment" key={member.id}>
                    {member.email}
                    {project.state === 'active' && <Form zh={zh} secondary submit={t('Remove member','移除成员')}
                      action={() => changeProject(path + '/membership', {user_id:member.id,allow:false})}/>}
                  </li>)}</ul>
                {project.state === 'active' && available.length > 0 && <Form zh={zh} submit={t('Add member','添加成员')}
                  action={fields => changeProject(path + '/membership', {...fields,allow:true})}>
                  <div className="field">
                    <Label.Root htmlFor={'group-member-' + group.id}>{t('Member','成员')}</Label.Root>
                    <select id={'group-member-' + group.id} name="user_id">{available.map(member => (
                      <option value={member.id} key={member.id}>{member.email}</option>
                    ))}</select>
                  </div>
                </Form>}
                {project.state === 'active' && <Form zh={zh} secondary submit={t('Delete group','删除用户组')}
                  action={() => changeProject(path + '/delete', {})}>
                  <label className="check"><input type="checkbox" required/>
                    {t('Delete this group, remove its website assignments, and cancel pending invitations that include it.',
                      '删除此组，移除其网站分配，并取消包含此组的待接受邀请。')}
                  </label>
                </Form>}
              </section>;
            })}
          </>}
          {section === 'websites' && <>
            <section className="panel"><h2>{t('Registered websites','已登记的网站')}</h2>
              {project.state!=='active' && <p>{t('Project sign-in is unavailable. Saved assignments are shown below.',
                '项目登录当前不可用。下方仍显示已保存的准入配置。')}</p>}
              {!details.clients.length && <p>{t('No websites yet.','尚无网站。')}</p>}
              <ul className="rows">{details.clients.map(client => <li key={client.id}>
                <strong>{client.name}</strong>
                <dl><dt>{t('Client ID','客户端 ID')}</dt><dd><code>{client.id}</code></dd>
                  <dt>{t('Callback URL','回调 URL')}</dt><dd>{client.redirect_uri}</dd>
                  <dt>{t('Website login URL','网站登录 URL')}</dt><dd>{client.login_uri}</dd>
                  <dt>{t('Token authentication','令牌端点认证')}</dt><dd><code>{client.token_auth_method}</code></dd>
                  <dt>PKCE</dt><dd>{client.allow_no_pkce ? t('S256 when requested, legacy exception enabled','发送 challenge 时使用 S256，已开启旧版兼容') : t('S256 required','必须使用 S256')}</dd>
                </dl>
                <SecretRotation object={client} kind="website" active={project.state==='active'} zh={zh}
                  change={(name,body)=>changeSecret(project,name,body)}/>
                <ul className="rows">{details.grants.filter(grant => grant.client_id === client.id).map(grant => <li className="assignment" key={grant.user_id}>
                  {details.members.find(member => member.id === grant.user_id)?.email}
                  {project.state === 'active' && <Form zh={zh} secondary submit={t('Remove access','移除准入')} action={() => changeProject('/grant', {...grant, allow: false})}/>}
                </li>)}</ul>
                {(details.groups.length > 0 || details.access.some(source => source.client_id === client.id)) && <>
                  <h3>{t('Group assignments','用户组分配')}</h3>
                  <ul className="rows">{details.group_grants.filter(grant => grant.client_id === client.id).map(grant => (
                    <li className="assignment" key={grant.group_id}>
                      {details.groups.find(group => group.id === grant.group_id)?.name}
                      {project.state === 'active' && <Form zh={zh} secondary submit={t('Remove group access','移除组准入')}
                        action={() => changeProject('/groups/' + grant.group_id + '/grant', {client_id:client.id,allow:false})}/>}
                    </li>
                  ))}</ul>
                  {project.state === 'active' && details.groups.some(group => !details.group_grants.some(grant => grant.client_id === client.id && grant.group_id === group.id)) &&
                    <Form zh={zh} submit={t('Assign group','分配给用户组')}
                      action={fields => changeProject('/groups/' + fields.group_id + '/grant', {client_id:client.id,allow:true})}>
                      <div className="field">
                        <Label.Root htmlFor={'website-group-' + client.id}>{t('Group','用户组')}</Label.Root>
                        <select id={'website-group-' + client.id} name="group_id">{details.groups
                          .filter(group => !details.group_grants.some(grant => grant.client_id === client.id && grant.group_id === group.id))
                          .map(group => <option key={group.id} value={group.id}>{group.name}</option>)}</select>
                      </div>
                    </Form>}
                  <h3>{t('Configured access','已配置的准入')}</h3>
                  <ul className="rows">{details.members.map(member => {
                    const sources = details.access.filter(source => source.client_id === client.id && source.user_id === member.id);
                    return sources.length ? <li key={member.id}><span>{member.email} · {sources.map(source => source.group_id
                      ? t('Group','用户组') + ' ' + details.groups.find(group => group.id === source.group_id)?.name
                      : t('Direct','直接分配')).join(' · ')}</span>
                      {member.disabled && <> · <span>{t('Unavailable: member disabled','不可用：成员已禁用')}</span></>}
                    </li> : null;
                  })}</ul>
                </>}
                {project.state === 'active' && details.members.some(member => !details.grants.some(g => g.user_id === member.id && g.client_id === client.id)) &&
                  <Form zh={zh} submit={t('Assign website','分配网站')} action={fields => changeProject('/grant', {...fields, client_id:client.id, allow:true})}>
                    <div className="field"><Label.Root htmlFor={'member-' + client.id}>{t('Member','成员')}</Label.Root>
                      <select id={'member-' + client.id} name="user_id">
                        {details.members.filter(member => !details.grants.some(g => g.user_id === member.id && g.client_id === client.id))
                          .map(member => <option key={member.id} value={member.id}>{member.email}</option>)}
                      </select>
                    </div>
                  </Form>}
              </li>)}</ul>
            </section>
            {project.state === 'active' && <section className="panel"><h2>{t('Register a website','登记网站')}</h2>
              <Form key={websiteFormVersion} zh={zh} submit={t('Register website','登记网站')} action={fields => prepareDelivery(project, fields.name.trim(), '/clients', {...fields, trusted: fields.trusted === 'on', allow_no_pkce: fields.allow_no_pkce === 'on'})}>
                <Field name="name" label={t('Website name','网站名称')}/>
                <Field name="redirect_uri" type="url" label={t('Exact HTTPS callback URL','精确 HTTPS 回调 URL')}/>
                <Field name="login_uri" type="url" label={t('Website login URL','网站登录 URL')}/>
                <div className="field"><Label.Root htmlFor="token-auth-method">{t('Token authentication','令牌端点认证')}</Label.Root>
                  <select id="token-auth-method" name="token_auth_method" value={tokenAuthMethod} onChange={e => setTokenAuthMethod(e.target.value)}>
                    <option value="client_secret_basic">client_secret_basic</option>
                    <option value="client_secret_post">client_secret_post</option>
                  </select>
                </div>
                {tokenAuthMethod === 'client_secret_post' && <label className="check">
                  <input name="allow_no_pkce" type="checkbox"/>
                  {t('Allow this confidential website to omit PKCE (legacy compatibility). Use only if the website cannot send S256.', '允许此机密网站省略 PKCE（旧版兼容）。仅在网站无法发送 S256 时开启。')}
                </label>}
                <label className="check"><input required type="checkbox" name="trusted"/>{t('Trust this first-party website to receive requested profile information without a consent prompt.','信任此一方网站，无需提示同意即可接收请求的个人资料。')}</label>
              </Form>
            </section>}
          </>}
          {section === 'mcp' && <McpAdmin configuration={details.mcp} members={details.members} groups={details.groups}
            active={project.state==='active'} zh={zh} change={changeProject}
            changeSecret={(name,body)=>changeSecret(project,name,body)}
            register={(name,endpoint,body)=>prepareDelivery(project,name,endpoint,body)}/>}
          {section === 'audit' && <AuditPanel key={project.id} path={path+'/audit'} zh={zh}/>}
        </>}
      </main>
    </div>}
    {listing && delivery?.session.current_session_id === listing.current_session_id && project?.state === 'active' && project.id === delivery.project.id && <ReviewedDelivery key={delivery.attempt.id} path={path+'/delivery-status'} session={delivery.session} attempt={delivery.attempt} issued={Boolean(credential)} requiresActive zh={zh} title={!credential?'':'links' in credential ? t('Member invitation','成员邀请') : 'url' in credential ? (credential.recovery ? t('Member password recovery','成员密码恢复') : t('Member invitation','成员邀请')) : credential.kind==='mcp-resource'?t('Resource introspection credentials','资源自省凭据'):
        credential.kind==='mcp-client'?t('MCP client credentials','MCP 客户端凭据'):t('Client credentials','客户端凭据')}
      close={delivery.attempt.close} lose={loseDelivery}>
      {credential && <><dl>
        <dt>{t('Project','项目')}</dt><dd>{delivery.project.name}</dd>
        <dt>{t('Login host','登录域名')}</dt><dd>{delivery.project.host}</dd>
        <dt>{'url' in credential || 'links' in credential ? t('Recipient','收件人') : credential.kind && credential.kind!=='website'?t('Registration','登记对象'):t('Website','网站')}</dt><dd>{delivery.target}</dd>
        {'url' in credential && credential.recovery && <>
          <dt>{t('Recovery mode','恢复模式')}</dt>
          <dd>{credential.revoke_passkeys
            ? t('Existing passkeys and sessions were revoked immediately.','已立即吊销现有通行密钥及会话。')
            : t('Existing passkeys were kept. Sessions will end when the password is reset.','已保留现有通行密钥。会话将在重设密码时结束。')}</dd>
        </>}
        {delivery.groups && delivery.groups.length > 0 && <><dt>{t('Initial groups','初始用户组')}</dt><dd>{delivery.groups.join(' · ')}</dd></>}
      </dl>
      {'links' in credential ? <>
        <p>{t('Send each single-use link privately to its intended recipient. Copy it now.','请将各单次链接私下发给对应收件人，并立即复制。')}</p>
        <ul className="rows">{credential.links.map(link=><li key={link.email}>
          {credential.links.length>1 && <strong>{link.email}</strong>}
          <p>{t('Expires','过期时间')} <time dateTime={link.expires_at}>{new Date(link.expires_at).toLocaleString(zh?'zh-CN':'en')}</time></p>
          <CopyCredential zh={zh} label={credential.links.length===1?t('Invitation link','邀请链接'):t('Invitation link for','邀请链接收件人')+' '+link.email} value={link.url}/>
        </li>)}</ul>
      </> : 'url' in credential ? <><p>{credential.recovery
          ? t('Send this single-use link privately. It expires in 30 minutes.','请私下发送此单次链接，有效期为 30 分钟。')
          : t('Send this single-use link privately. It expires in seven days.','请私下发送此单次链接，有效期为七天。')}</p>
        <CopyCredential zh={zh} label={credential.recovery?t('Recovery link','恢复链接'):t('Invitation link','邀请链接')} value={credential.url}/></>
        : <><p>{t('Copy this secret now. It is shown once.','请立即复制此密钥。它仅显示一次。')}</p>
          <dl><dt>{credential.kind==='mcp-resource'?t('Resource ID','资源 ID'):t('Client ID','客户端 ID')}</dt><dd><code>{credential.id}</code></dd></dl>
          {credential.token_endpoint_auth_method&&<dl><dt>{t('Token authentication method','令牌认证方式')}</dt>
            <dd data-token-authentication={credential.token_endpoint_auth_method}>{credential.token_endpoint_auth_method}</dd></dl>}
          {credential.previous_secret_expires_at && <p>{t('Previous secret expires','旧密钥到期时间')}{' '}
            <time dateTime={credential.previous_secret_expires_at}>{new Date(credential.previous_secret_expires_at)
              .toLocaleString(zh?'zh-CN':'en',{dateStyle:'medium',timeStyle:'long'})}</time>
          </p>}
          <CopyCredential zh={zh} label={credential.kind==='mcp-resource'?t('Resource secret','资源密钥'):
            credential.kind==='mcp-client'?t('MCP client secret','MCP 客户端密钥'):t('Client secret','客户端密钥')} value={credential.secret}/></>}</>}
    </ReviewedDelivery>}
  </>;
}

const entry = location.pathname;
createRoot(document.getElementById('root')!).render(
  entry === '/console/invite' || entry === '/console/recovery'
    ? <AdministratorLink recovery={entry === '/console/recovery'}/>
    : <Console/>
);
