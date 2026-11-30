import { McpAdmin, type McpConfiguration, type McpRegistration } from './mcp';
import { ConfirmPasskey, PasskeyLogin, PasskeySettings } from './passkeys';
import { DomainPanel, type DomainProject, type DomainRecord } from './console_domains';
import { Administrators, AdministratorLink } from './console_administrators';
import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api, ApiError, Brand, CopyCredential, Delivery, Field, Form, init, useLinkToken, message, useLanguage } from './shared';
import * as Label from '@radix-ui/react-label';

type Project = DomainProject;
type Member = { id: string; email: string };
type Client = { id: string; name: string; redirect_uri: string; login_uri: string; token_auth_method: string; allow_no_pkce: boolean };
type Grant = { client_id: string; user_id: string };
type Group = { id: string; name: string; member_ids: string[] };
type GroupGrant = { client_id: string; group_id: string };
type AccessSource = Grant & { group_id: string | null };
type Details = { mcp:McpConfiguration; domain_record?:DomainRecord|null; project: Project; members: Member[]; clients: Client[]; grants: Grant[]; groups: Group[]; group_grants: GroupGrant[]; access: AccessSource[]; events: {actor: string | null; action: string; target: string; at: string}[] };
type Listing = { projects: Project[]; hosts: string[]; email: string; instance_admin: boolean };
type Credential = { url: string; recovery?: boolean; revoke_passkeys?: boolean } | { id: string; secret: string; kind?:'mcp-resource'|'mcp-client' };
type PendingDelivery = {
  account: string;
  project: Project;
  target: string;
  credential?: Credential;
  groups?: string[];
};
type Section = 'overview'|'members'|'groups'|'websites'|'mcp'|'audit';
const securityPage = location.pathname === '/console/security';
const claimPage = location.pathname.endsWith('/claim');
const base = '/api/console';

function Console() {
  const { t, zh, switcher } = useLanguage();
  const claimToken = useLinkToken();
  const [listing, setListing] = useState<Listing>();
  const [inviteFormVersion, setInviteFormVersion] = useState(0);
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
  const deliveryLocked = useRef(false);
  const deliveryProject = useRef<string|undefined>(undefined);
  const [adminDelivery, setAdminDelivery] = useState(false);
  const adminDeliveryLocked = useRef(false);
  const view = useRef(0);
  const authEpoch = useRef(0);
  const authenticatedEmail = useRef<string | undefined>(undefined);
  const detailsRequest = useRef(0);
  const scopeRequest = useRef(0);
  const selectedProject = useRef('');
  const [refreshing, setRefreshing] = useState(false);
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
    setDelivery(undefined);
    setAdminDelivery(false);
    adminDeliveryLocked.current = false;
    deliveryLocked.current = false;
    deliveryProject.current = undefined;
    setReauthenticate(false);
    setReauthenticated(false);
  }

  async function refreshList() {
    const epoch = authEpoch.current;
    const request = ++scopeRequest.current;
    const updated = await api<Listing>(base + '/projects');
    if (authEpoch.current !== epoch || request !== scopeRequest.current) return undefined;
    if (authenticatedEmail.current !== updated.email) {
      clearContext();
      authenticatedEmail.current = updated.email;
      setError(undefined);
    }
    if (!updated.instance_admin) {
      setShowAdministrators(false);
      if (adminDeliveryLocked.current) lockAdminDelivery(false);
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
        authenticatedEmail.current = undefined;
        clearContext();
        setListing(undefined);
        setError(new ApiError(401, code));
      }
    }
    window.addEventListener('signstead-console-auth', authRequired);
    return () => window.removeEventListener('signstead-console-auth', authRequired);
  }, [listing]);

  function selectProject(id: string) {
    if (deliveryLocked.current) return;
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
    try {
      const result = await api<Details>(projectPath);
      if (view.current === projectView && detailsRequest.current === request) {
        if (result.project.state !== 'active' && deliveryProject.current === result.project.id) {
          closeDelivery();
          setError(new ApiError(409,'delivery_project_inactive'));
        }
        setDetails(result);
      }
    } catch (error) {
      if (view.current === projectView && detailsRequest.current === request) throw error;
    }
  }

  async function projectError(error: unknown, projectView: number) {
    if (view.current !== projectView) return;
    if (!(error instanceof ApiError)) return;
    if (error.status === 404 || error.message === 'access_denied') await refreshList();
    if (['project_state_changed','domain_proposal_changed','domain_check_changed','domain_check_expired'].includes(error.message)) {
      await refreshList();
      await refreshDetails(path, projectView);
      report(projectView,error);
    }
  }

  function report(viewAtStart: number, error: unknown) {
    if (view.current === viewAtStart) setError(error);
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

  async function changeProject<T = void>(action: string, body: unknown): Promise<T> {
    const projectView = view.current;
    try {
      const result = await api<T>(path + action, body);
      if (view.current === projectView) {
        if (action === '/draft/cancel') selectProject('');
        await refreshList();
      }
      await refreshDetails(path, projectView);
      return result;
    } catch (error) {
      await projectError(error, projectView);
      throw error;
    }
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

  function lockAdminDelivery(locked: boolean) {
    deliveryLocked.current = locked;
    adminDeliveryLocked.current = locked;
    setAdminDelivery(locked);
  }

  function closeDelivery() {
    deliveryLocked.current = false;
    deliveryProject.current = undefined;
    setDelivery(undefined);
  }

  async function prepareDelivery(project: Project, target: string, action: '/invite' | '/clients' | '/recover' | McpRegistration, body: unknown, groups?: string[]) {
    if (deliveryLocked.current || !listing) return;
    deliveryLocked.current = true;
    deliveryProject.current = project.id;
    const account = listing.email;
    const epoch = authEpoch.current;
    const pending = {project, target, groups, account};
    const projectView = view.current;
    setDelivery(pending);
    try {
      const credential = await api<Credential>(`${base}/projects/${project.id}${action}`, body);
      if (epoch !== authEpoch.current || projectView !== view.current) return;
      const current = await refreshList();
      if (epoch !== authEpoch.current || projectView !== view.current) return;
      if (current?.email !== account || !current.projects.some(item => item.id === project.id && item.state === 'active')) {
        closeDelivery();
        return;
      }
      setDelivery({...pending, credential});
      if (action === '/clients') {
        setTokenAuthMethod('client_secret_basic');
        setWebsiteFormVersion(version => version + 1);
      } else if (action === '/invite') {
        setInviteFormVersion(version => version + 1);
      } else if (action === '/recover') {
        const key = project.id + '/' + target;
        setRecoveryFormVersions(versions => ({...versions, [key]: (versions[key] ?? 0) + 1}));
      }
    } catch (error) {
      if (epoch === authEpoch.current && projectView === view.current) closeDelivery();
      await projectError(error, projectView);
      throw error;
    }
    if (action === '/clients' || action.startsWith('/mcp/')) {
      try {
        await refreshDetails(path, projectView);
      } catch (error) {
        try {
          await projectError(error, projectView);
          report(projectView, error);
        } catch (refreshError) {
          report(projectView, refreshError);
        }
      }
    }
  }

  useEffect(() => {
    if (!delivery?.credential) return;
    const {account,project:delivering}=delivery;
    const projectView = view.current;
    let busy = false;
    async function checkDelivery() {
      if (busy || view.current !== projectView || deliveryProject.current !== delivering.id) return;
      busy = true;
      try {
        const status=await api<{email:string;state:Project['state']}>(path+'/delivery-status');
        if (view.current !== projectView || deliveryProject.current !== delivering.id) return;
        if (status.email !== account) {
          closeDelivery();
          await refreshList();
        } else if (status.state !== 'active') {
          closeDelivery();
          await refreshDetails(path, projectView);
          report(projectView,new ApiError(409,'delivery_project_inactive'));
        }
      } catch (error) {
        try { await projectError(error, projectView); }
        catch (refreshError) { report(projectView, refreshError); }
      } finally {
        busy = false;
      }
    }
    const timer = window.setInterval(checkDelivery, 2000);
    window.addEventListener('focus', checkDelivery);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', checkDelivery);
    };
  }, [delivery?.credential, path]);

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
        if (deliveryLocked.current) return;
        await api(base + '/logout', {}); location.assign('/console');
      }}/>}</div>
    </header>
    {Boolean(error) && <p className="banner error" role="alert">{message(error, zh)}</p>}
    {!ready && !error && <main className="center"><p role="status">{t('Loading…','加载中…')}</p></main>}
    {ready && !listing && <main className="center"><section className="panel auth-panel">
      <h1>{claimPage ? t('Claim Signstead','认领 Signstead') : t('Sign in to the console','登录管理控制台')}</h1>
      {!claimPage && <PasskeyLogin base={base} zh={zh} done={()=>location.assign(securityPage?'/console/security':'/console')}/>}
      <Form zh={zh} submit={claimPage ? t('Create administrator','创建管理员') : t('Sign in','登录')}
        action={async fields => {
          await api(base + (claimPage ? '/claim' : '/login'), claimPage ? {...fields, token: claimToken} : fields);
          location.assign(securityPage?'/console/security':'/console');
        }}>
        <Field name="email" type="email" label={t('Email','邮箱')} autocomplete="username"/>
        <Field name="password" type="password" label={t('Password','密码')}
          autocomplete={claimPage ? 'new-password' : 'current-password'} minLength={claimPage ? 12 : undefined}/>
      </Form>
    </section></main>}
    {listing && securityPage && <main className="center"><section className="panel auth-panel">
      <h1>{t('Account security','账号安全')}</h1>
      <a href="/console">{t('Back to projects','返回项目')}</a>
      <PasskeySettings key={listing.email} base={base} zh={zh}/>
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
    {listing && !securityPage && <div className="workspace">
      <aside>
        <nav aria-label={t('Console navigation','控制台导航')}>
          {!(delivery || adminDelivery) && <a className="nav-button" href="/console/security">{t('Account security','账号安全')}</a>}
          <button className="nav-button" aria-current={!selected && !showAdministrators ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => {
            if (deliveryLocked.current) return;
            setShowAdministrators(false);
            selectProject('');
            const startingView = view.current;
            void refreshList().catch(error => report(startingView, error));
          }}>{t('Projects','项目')}</button>
          {listing.instance_admin && <button className="nav-button" aria-current={showAdministrators ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => {
            if (deliveryLocked.current) return;
            void openAdministrators();
          }}>{t('Administrators','管理员')}</button>}
          {selected && <>
            <Label.Root htmlFor="project-switch" className="nav-heading">{t('Current project','当前项目')}</Label.Root>
            <select id="project-switch" value={selected} disabled={Boolean(delivery) || adminDelivery} onChange={e => selectProject(e.target.value)}>
              {listing.projects.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
            </select>
            {nav.map(([key, label]) => <button className="nav-button" key={key} aria-current={section === key ? 'page' : undefined} disabled={Boolean(delivery) || adminDelivery} onClick={() => { if (!deliveryLocked.current) setSection(key); }}>{label}</button>)}
          </>}
        </nav>
      </aside>
      <main className="content">
        {showAdministrators && listing.instance_admin && <Administrators projects={listing.projects} zh={zh} lockNavigation={lockAdminDelivery} account={listing.email} refreshScope={refreshList}/>}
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
              websites={details.clients.map(client => client.name)} record={details.domain_record}/>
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
                {project.state === 'active' && <details>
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
              </li>)}</ul>
            </section>
            {project.state === 'active' && <section className="panel"><h2>{t('Invite a member','邀请成员')}</h2>
              <Form key={inviteFormVersion} zh={zh} submit={t('Create invitation','创建邀请')} action={fields => {
                const groups = details.groups.filter(group => fields['group-' + group.id] === 'on');
                return prepareDelivery(project, fields.email.trim().toLowerCase(), '/invite',
                  {email: fields.email, group_ids: groups.map(group => group.id)}, groups.map(group => group.name));
              }}>
                <Field name="email" label={t('Member email','成员邮箱')} type="email" initial={listing.email}/>
                {details.groups.length > 0 && <fieldset>
                  <legend>{t('Initial groups (optional)','初始用户组（可选）')}</legend>
                  {details.groups.map(group => <label className="check" key={group.id}>
                    <input type="checkbox" name={'group-' + group.id}/>{group.name}
                  </label>)}
                </fieldset>}
              </Form>
            </section>}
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
              {!details.clients.length && <p>{t('No websites yet.','尚无网站。')}</p>}
              <ul className="rows">{details.clients.map(client => <li key={client.id}>
                <strong>{client.name}</strong>
                <dl><dt>{t('Client ID','客户端 ID')}</dt><dd><code>{client.id}</code></dd>
                  <dt>{t('Callback URL','回调 URL')}</dt><dd>{client.redirect_uri}</dd>
                  <dt>{t('Website login URL','网站登录 URL')}</dt><dd>{client.login_uri}</dd>
                  <dt>{t('Token authentication','令牌端点认证')}</dt><dd><code>{client.token_auth_method}</code></dd>
                  <dt>PKCE</dt><dd>{client.allow_no_pkce ? t('S256 when requested, legacy exception enabled','发送 challenge 时使用 S256，已开启旧版兼容') : t('S256 required','必须使用 S256')}</dd>
                </dl>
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
                  <h3>{t('Effective access','有效准入')}</h3>
                  <ul className="rows">{details.members.map(member => {
                    const sources = details.access.filter(source => source.client_id === client.id && source.user_id === member.id);
                    return sources.length ? <li key={member.id}>{member.email} · {sources.map(source => source.group_id
                      ? t('Group','用户组') + ' ' + details.groups.find(group => group.id === source.group_id)?.name
                      : t('Direct','直接分配')).join(' · ')}</li> : null;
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
            register={(name,endpoint,body)=>prepareDelivery(project,name,endpoint,body)}/>}
          {section === 'audit' && <section className="panel"><table><thead><tr>
            <th>{t('Actor','操作者')}</th><th>{t('Action','操作')}</th><th>{t('Target','对象')}</th><th>{t('Time','时间')}</th>
          </tr></thead><tbody>{details.events.map((event, i) => <tr key={i}><td>{event.actor ?? '—'}</td><td>{event.action}</td><td>{event.target}</td><td>{new Date(event.at).toLocaleString(zh ? 'zh-CN' : 'en')}</td></tr>)}</tbody></table></section>}
        </>}
      </main>
    </div>}
    {listing && delivery?.account === listing.email && project?.state === 'active' && project.id === delivery.project.id && credential && <Delivery title={'url' in credential ? (credential.recovery ? t('Member password recovery','成员密码恢复') : t('Member invitation','成员邀请')) : credential.kind==='mcp-resource'?t('Resource introspection credentials','资源自省凭据'):
        credential.kind==='mcp-client'?t('MCP client credentials','MCP 客户端凭据'):t('Client credentials','客户端凭据')}
      close={closeDelivery} closeLabel={t('Done','完成')}>
      <dl>
        <dt>{t('Project','项目')}</dt><dd>{delivery.project.name}</dd>
        <dt>{t('Login host','登录域名')}</dt><dd>{delivery.project.host}</dd>
        <dt>{'url' in credential ? t('Recipient','收件人') : credential.kind?t('Registration','登记对象'):t('Website','网站')}</dt><dd>{delivery.target}</dd>
        {'url' in credential && credential.recovery && <>
          <dt>{t('Recovery mode','恢复模式')}</dt>
          <dd>{credential.revoke_passkeys
            ? t('Existing passkeys and sessions were revoked immediately.','已立即吊销现有通行密钥及会话。')
            : t('Existing passkeys were kept. Sessions will end when the password is reset.','已保留现有通行密钥。会话将在重设密码时结束。')}</dd>
        </>}
        {delivery.groups && delivery.groups.length > 0 && <><dt>{t('Initial groups','初始用户组')}</dt><dd>{delivery.groups.join(' · ')}</dd></>}
      </dl>
      {'url' in credential ? <><p>{credential.recovery
          ? t('Send this single-use link privately. It expires in 30 minutes.','请私下发送此单次链接，有效期为 30 分钟。')
          : t('Send this single-use link privately. It expires in seven days.','请私下发送此单次链接，有效期为七天。')}</p>
        <CopyCredential zh={zh} label={credential.recovery?t('Recovery link','恢复链接'):t('Invitation link','邀请链接')} value={credential.url}/></>
        : <><p>{t('Copy this secret now. It is shown once.','请立即复制此密钥。它仅显示一次。')}</p>
          <dl><dt>{credential.kind==='mcp-resource'?t('Resource ID','资源 ID'):t('Client ID','客户端 ID')}</dt><dd><code>{credential.id}</code></dd></dl>
          <CopyCredential zh={zh} label={credential.kind==='mcp-resource'?t('Resource secret','资源密钥'):
            credential.kind==='mcp-client'?t('MCP client secret','MCP 客户端密钥'):t('Client secret','客户端密钥')} value={credential.secret}/></>}
    </Delivery>}
  </>;
}

const entry = location.pathname;
createRoot(document.getElementById('root')!).render(
  entry === '/console/invite' || entry === '/console/recovery'
    ? <AdministratorLink recovery={entry === '/console/recovery'}/>
    : <Console/>
);
