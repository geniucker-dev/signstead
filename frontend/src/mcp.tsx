import { SecretRotation, type SecretChange, type SecretState } from './secret_rotation';
import { useState } from 'react';
import { api, ApiError, Brand, Field, Form, message, useLanguage } from './shared';
import { PasskeyLogin } from './passkeys';
import { usePendingAuthorization } from './pending-authorization';

const projectApi='/api/project';
type Scope={scope:string;description:string};
type Resource=SecretState & {uri:string;enabled:boolean;scopes:Scope[]};
type Client=SecretState & {resource_id:string;enabled:boolean;allow_offline:boolean;token_endpoint_auth_method:string;redirect_uri:string;scopes:string[]};
type Source={resource_id:string;scope:string;kind:'member'|'group';subject:string};
type ManagedConnection={id:string;resource_id:string;member:string;client:string;scopes:string[];offline_until:string|null};
export type McpConfiguration={resources:Resource[];clients:Client[];sources:Source[];connections:ManagedConnection[]};
export type McpRegistration='/mcp/resources'|'/mcp/clients';

function parseDefinitions(text:string) {
  return text.trim().split('\n').map(line=>{
    const [scope,...description]=line.trim().split(/\s+/);
    return {scope,description:description.join(' ')};
  });
}

export function McpAdmin({configuration,members,groups,active,zh,register,change,changeSecret}:{
  configuration:McpConfiguration;
  members:{id:string;email:string;disabled:boolean}[];
  groups:{id:string;name:string}[];
  active:boolean;
  zh:boolean;
  register:(name:string,endpoint:McpRegistration,body:unknown)=>Promise<void>;
  change:(endpoint:string,body:unknown)=>Promise<void>;
  changeSecret:(name:string,body:SecretChange)=>Promise<void>;
}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [clientFormVersions,setClientFormVersions]=useState<Record<string,number>>({});
  return <>
    <section className="panel">
      <h2>{t('Resources and clients','资源与客户端')}</h2>
      {!active && <p>{t('MCP is unavailable for this project. Saved permissions are shown below.',
        '此项目当前无法使用 MCP。下方仍显示已保存的权限配置。')}</p>}
      {!configuration.resources.length && <p>{t('No MCP resources registered.','尚未登记 MCP 资源。')}</p>}
      {configuration.resources.map(resource=>{
        const sources=configuration.sources.filter(source=>source.resource_id===resource.id);
        const clients=configuration.clients.filter(client=>client.resource_id===resource.id);
        const connections=configuration.connections.filter(connection=>connection.resource_id===resource.id);
        const toggle=(kind:'resource'|'client',object:{id:string;enabled:boolean})=>
          change('/mcp/status',{kind,id:object.id,enabled:!object.enabled});
        return <section className="panel" aria-label={resource.name} key={resource.id}>
          <h3>{resource.name}</h3>
          <dl><dt>{t('Resource ID','资源 ID')}</dt><dd><code>{resource.id}</code></dd></dl>
          <p><code>{resource.uri}</code> · {resource.enabled?t('Enabled','已启用'):t('Disabled','已停用')}</p>
          <ul className="rows">{resource.scopes.map(scope=>
            <li key={scope.scope}><code>{scope.scope}</code> · {scope.description}</li>)}</ul>
          {active && <Form zh={zh} secondary submit={resource.enabled?t('Disable resource','停用资源'):t('Enable resource','启用资源')}
            action={()=>toggle('resource',resource)}>
            {resource.enabled&&<label className="check"><input required type="checkbox"/>
              {t('Disconnect existing grants for this resource.','撤销此资源的现有连接。')}</label>}
          </Form>}

          <SecretRotation object={resource} kind="mcp-resource" active={active} zh={zh} change={changeSecret}/>
          <h4>{t('Permission sources','权限来源')}</h4>
          {!sources.length&&<p>{t('No permissions assigned.','尚未分配权限。')}</p>}
          <ul className="rows">{sources.map(source=>{
            const member=source.kind==='member'?members.find(user=>user.id===source.subject):undefined;
            const name=source.kind==='member'?member?.email:
              groups.find(group=>group.id===source.subject)?.name;
            return <li className="assignment" key={source.kind+source.subject+source.scope}>
              <span>{source.kind==='member'?t('Member','成员'):t('Group','组')} {name} · <code>{source.scope}</code></span>
              {member?.disabled && <span>{t('Unavailable: member disabled','不可用：成员已禁用')}</span>}
              {active&&<Form zh={zh} secondary submit={t('Remove resource permission','撤销资源权限')}
                action={()=>change('/mcp/access',{...source,resource:resource.id,allow:false})}/>}
            </li>;
          })}</ul>
          {active && (members.length>0 || groups.length>0) && <Form zh={zh} submit={t('Assign resource permission','分配资源权限')}
            action={fields=>{
              const [kind,subject]=fields.subject.split(':');
              return change('/mcp/access',{resource:resource.id,scope:fields.scope,kind,subject,allow:true});
            }}>
            <label className="field">{t('Member or group','成员或组')}
              <select name="subject" required defaultValue="">
                <option value="" disabled>{t('Choose a member or group','请选择成员或组')}</option>
                {members.map(user=><option key={user.id} value={'member:'+user.id}>{user.email}</option>)}
                {groups.map(group=><option key={group.id} value={'group:'+group.id}>{t('Group','组')} {group.name}</option>)}
              </select>
            </label>
            <label className="field">{t('Permission scope','权限范围')}
              <select name="scope" required defaultValue="">
                <option value="" disabled>{t('Choose a scope','请选择权限范围')}</option>
                {resource.scopes.map(scope=><option key={scope.scope}>{scope.scope}</option>)}
              </select>
            </label>
          </Form>}

          <h4>{t('Member connections','成员连接')}</h4>
          {!connections.length&&<p>{t('No member connections.','暂无成员连接。')}</p>}
          <ul className="rows">{connections.map(connection=><li className="assignment" key={connection.id}>
            <span>{connection.member} · {connection.client} · {connection.scopes.join(' · ')}
              {connection.offline_until && <> · {t('Offline access','离线访问')}</>}</span>
            {active&&<Form zh={zh} secondary submit={t('Disconnect member','撤销成员连接')}
              action={()=>change('/mcp/disconnect',{id:connection.id})}/>}
          </li>)}</ul>

          <h4>{t('Pre-registered MCP clients','预登记 MCP 客户端')}</h4>
          <ul className="rows">{clients.map(client=><li key={client.id}>
            <h5>{client.name}</h5>
            <dl><dt>{t('Client ID','客户端 ID')}</dt><dd>{client.id}</dd>
              <dt>{t('Exact callback','精确回调')}</dt><dd>{client.redirect_uri}</dd>
              <dt>{t('Token authentication method','令牌认证方式')}</dt><dd><code>{client.token_endpoint_auth_method}</code></dd>
              <dt>{t('Scope ceiling','权限上限')}</dt><dd>{client.scopes.join(' · ')}</dd>
              <dt>{t('Status','状态')}</dt><dd>{client.enabled?t('Enabled','已启用'):t('Disabled','已停用')}</dd>
              <dt>{t('Offline access requests','离线访问请求')}</dt><dd>{client.allow_offline?t('Allowed','允许'):t('Disabled','已停用')}</dd></dl>
            <SecretRotation object={client} kind="mcp-client" active={active} zh={zh} change={changeSecret}/>
            {active&&<Form zh={zh} secondary key={String(client.allow_offline)}
              submit={client.allow_offline?t('Disable offline access','停用离线访问'):t('Allow offline requests','允许请求离线访问')}
              action={()=>change('/mcp/offline',{id:client.id,allowed:!client.allow_offline})}>
              {client.allow_offline&&<label className="check"><input required type="checkbox"/>
                {t('Disconnect existing offline grants for this client.','撤销此客户端现有的离线连接。')}</label>}
            </Form>}
            {active&&<Form zh={zh} secondary submit={client.enabled?t('Disable MCP client','停用 MCP 客户端'):t('Enable MCP client','启用 MCP 客户端')}
              action={()=>toggle('client',client)}>
              {client.enabled&&<label className="check"><input required type="checkbox"/>
                {t('Disconnect existing grants for this client.','撤销此客户端的现有连接。')}</label>}
            </Form>}
          </li>)}</ul>
          {active&&<Form key={clientFormVersions[resource.id]??0} zh={zh} submit={t('Register MCP client','登记 MCP 客户端')}
            action={async fields=>{
              await register(fields['client-name-'+resource.id],'/mcp/clients',{
                name:fields['client-name-'+resource.id],redirect_uri:fields['mcp-callback-'+resource.id],resource:resource.id,
                scopes:resource.scopes.filter(scope=>fields['limit-'+scope.scope]==='on').map(scope=>scope.scope),
                allow_offline:fields['allow-offline']==='on',
              });
              setClientFormVersions(versions=>({...versions,[resource.id]:(versions[resource.id]??0)+1}));
            }}>
            <Field name={'client-name-'+resource.id} label={t('MCP client name','MCP 客户端名称')}/>
            <Field name={'mcp-callback-'+resource.id} type="url" label={t('MCP callback URL','MCP 回调 URL')}/>
            <label className="check"><input name="allow-offline" type="checkbox"/>
              {t('Allow this client to request offline access','允许此客户端请求离线访问')}</label>
            <fieldset><legend>{t('Scope ceiling','权限上限')}</legend>
              {resource.scopes.map(scope=><label className="check" key={scope.scope}>
                <input type="checkbox" name={'limit-'+scope.scope}/>{scope.scope} · {scope.description}
              </label>)}
            </fieldset>
          </Form>}
        </section>;
      })}
    </section>
    {active&&<section className="panel">
      <h2>{t('Register an MCP resource','登记 MCP 资源')}</h2>
      <Form zh={zh} submit={t('Register resource','登记资源')}
        action={fields=>register(fields['resource-name'],'/mcp/resources',{name:fields['resource-name'],uri:fields.uri,scopes:parseDefinitions(fields.scopes)})}>
        <Field name="resource-name" label={t('Resource name','资源名称')}/>
        <Field name="uri" type="url" label={t('Exact MCP resource URI','准确 MCP 资源 URI')}/>
        <label className="field">{t('Scopes and descriptions','权限范围及说明')}
          <textarea name="scopes" required rows={3} maxLength={4096} aria-describedby="scope-format"/>
        </label>
        <p id="scope-format">{t('Enter a scope identifier, a space, and its action description on each line.',
          '每行输入权限标识、一个空格及操作说明。')}</p>
      </Form>
    </section>}
  </>;
}

type Consent={status:'login'|'consent'|'unavailable';client:string;resource:string;uri:string;callback:string;project:string;offline:boolean;email?:string;review?:string;scopes?:Scope[]};

export function McpConsent() {
  const {t,zh,switcher}=useLanguage();
  const transaction=new URLSearchParams(location.search).get('transaction');
  const path=projectApi+'/mcp/consent';
  const pending=usePendingAuthorization<Consent>(path+'?transaction='+encodeURIComponent(transaction??''));
  const {request,error,failed,checking,blocked,refresh}=pending;
  async function act(action:()=>Promise<void>) {
    if (!pending.canSubmit()) return;
    try { await action(); }
    catch (error) {
      if (!(error instanceof ApiError)) throw error;
      if (error.message==='invalid_authorization') pending.fail(error);
      else if (error.message==='authorization_context_changed') refresh();
      else throw error;
    }
  }
  function decide(allow:boolean,offline=false) {
    return act(async()=>{
      const response=await api<{location:string}>(path,{transaction,allow,offline,review:request?.review});
      location.assign(response.location);
    });
  }
  return <>
    <header className="top"><Brand/>{switcher}</header>
    <main className="center"><section className="panel auth-panel">
      <h1>{t('Connect an MCP client','连接 MCP 客户端')}</h1>
      {request&&<p className="context">{request.project}</p>}
      {Boolean(error)&&<p role="alert">{failed
        ? t('This MCP request has expired or changed. Start again from the client.','此 MCP 请求已过期或发生变化，请从客户端重新发起。')
        : message(error,zh)}</p>}
      {checking&&<p role="status">{t('Checking sign-in…','正在核验登录状态…')}</p>}
      {Boolean(error)&&!failed&&<button type="button" onClick={refresh}>
        {t('Retry sign-in check','重新核验登录状态')}
      </button>}
      {request&&!failed&&<>
        <dl>
          <dt>{t('Requesting client','请求方')}</dt><dd>{request.client}</dd>
          <dt>{t('Callback','回调地址')}</dt><dd>{request.callback}</dd>
          {request.email&&<><dt>{t('Signed-in account','登录账号')}</dt><dd>{request.email}</dd></>}
          <dt>{t('Resource','资源')}</dt><dd>{request.resource} · {request.uri}</dd>
        </dl>
        {request.status==='login'&&<>
          <p>{t('Sign in to review this connection request.','请登录以核对此连接请求。')}</p>
          <PasskeyLogin base={projectApi} zh={zh} disabled={blocked} canSubmit={pending.canSubmit} done={refresh}/>
          <Form zh={zh} disabled={blocked} submit={t('Sign in','登录')} action={async fields=>{
            if (!pending.canSubmit()) return;
            await api(projectApi+'/login',fields);refresh();
          }}>
            <Field name="email" type="email" label={t('Email','邮箱')} autocomplete="username"/>
            <Field name="password" type="password" label={t('Password','密码')} autocomplete="current-password"/>
          </Form>
        </>}
        {request.scopes&&<>
          <h2>{t('Requested operations','请求的操作')}</h2>
          <ul className="rows">{request.scopes.map(item=>
            <li key={item.scope}>{item.description} · <code>{item.scope}</code></li>)}</ul>
        </>}
        {request.status==='unavailable'&&<p role="status">{t('Your account cannot grant all requested operations. Ask your project administrator for access.',
          '当前账号无法授权全部请求操作，请联系项目管理员。')}</p>}
        {request.status==='consent'&&<Form key={request.review} zh={zh} disabled={blocked} submit={t('Allow connection','允许连接')}
          action={fields=>decide(true,fields.offline==='on')}>
          {request.offline&&<label className="check"><input name="offline" type="checkbox"/>
            {t('Allow this client to use the listed permissions after I leave, for up to 30 days.',
              '允许此客户端在我离开后继续使用以上权限，最长 30 天。')}</label>}
        </Form>}
        {request.review&&<Form zh={zh} secondary disabled={blocked} submit={t('Switch account','切换账号')} action={()=>act(async()=>{
          await api(projectApi+'/mcp/switch-account',{transaction,review:request.review});
          refresh();
        })}/>}
        <Form zh={zh} secondary disabled={blocked} submit={t('Deny connection','拒绝连接')} action={()=>decide(false)}/>
      </>}
      <p><a href="/account">{t('Back to your account','返回账号')}</a></p>
    </section></main>
  </>;
}

export type McpConnection={id:string;client:string;resource:string;uri:string;scopes:string[];offline_until:string|null;offline_status:"pending"|"active"|"ended"|null};

export function McpConnections({zh,connections,disabled,disconnect}:{
  zh:boolean; connections:McpConnection[]; disabled:boolean; disconnect:(id:string)=>Promise<void>;
}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  return <section>
    <h2>{t('MCP connections','MCP 连接')}</h2>
    {connections.length===0&&<p>{t('No active connections.','暂无有效连接。')}</p>}
    <ul className="rows">{connections.map(connection=><li key={connection.id}>
      <h3>{connection.client}</h3><p>{connection.resource} · <code>{connection.uri}</code></p>
      <p>{connection.scopes.join(' · ')}</p>
      {connection.offline_status==='pending'&&<p>{t('Offline access approved. Waiting for the client to redeem the authorization code.',
        '已同意离线访问，正在等待客户端兑换授权码。')}</p>}
      {connection.offline_status==='ended'&&<p>{t('Offline access has ended.','离线访问已结束。')}</p>}
      {connection.offline_status==='active'&&connection.offline_until&&<p>{t('This client can use these permissions while you are away until',
        '该客户端可在你离开后继续使用以上权限，截止时间为')}{' '}
        <time dateTime={connection.offline_until}>{new Date(connection.offline_until).toLocaleString(zh?'zh-CN':'en')}</time>.</p>}
      <Form zh={zh} secondary disabled={disabled} submit={t('Disconnect','撤销连接')}
        action={()=>disconnect(connection.id)}/>
    </li>)}</ul>
  </section>;
}
