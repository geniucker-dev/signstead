import { CopyCredential, Field, Form } from './shared';

export type DomainProject = {
  id:string; name:string; host:string|null; candidate_host:string|null;
  state:'draft'|'active'|'suspended'|'retired'; issuer:string|null;
  domain_external:boolean; domain_verified:boolean; domain_live:boolean; domain_revision:string; domain_deadline:string|null;
};

export type DomainRecord = {name:string;type:'TXT';value:string};

export function DomainPanel({project,instance,zh,change,websites,record,recordStatus,refresh}:{
  project:DomainProject; instance:boolean; zh:boolean; websites:string[]; record?:DomainRecord|null;
  recordStatus:'checking'|'ready'|'unavailable'; refresh:()=>void;
  change:<T=void>(action:string,body:unknown)=>Promise<T>;
}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const draft=project.state==='draft';
  const paused=project.state==='suspended';
  const awaitingTxt=project.domain_live && project.domain_external && !project.domain_verified;
  const start=()=>change(draft?'/domain/reserve':'/domain/recheck',{
    host:draft?project.candidate_host:project.host,revision:project.domain_revision,operation:awaitingTxt?'replace':'start'
  });
  return <section className="panel">
    <h2>{t('Login domain','登录域名')}</h2>
    <button type="button" className="secondary" onClick={refresh}>{t('Refresh domain status','刷新域名状态')}</button>
    <dl>
      {draft && <><dt>{t('Candidate host','候选域名')}</dt><dd>{project.candidate_host??'—'}</dd></>}
      <dt>{t('Host','域名')}</dt><dd>{project.host??'—'}</dd>
      {project.issuer && <><dt>{t('Issuer','签发方')}</dt><dd>{project.issuer}</dd></>}
      {project.domain_deadline && <><dt>{t('Check expires','检查到期')}</dt><dd>{project.domain_deadline}</dd></>}
    </dl>
    {draft && <Form key={project.candidate_host??''} zh={zh} secondary submit={t('Save draft proposal','保存草稿提报')}
      action={fields=>change('/domain/proposal',{name:fields['draft-name'],host:fields['candidate-host']})}>
      <Field name="draft-name" label={t('Draft project name','草稿项目名称')} initial={project.name}/>
      <div className="field">
        <label htmlFor="candidate-host">{t('Proposed login host','拟用登录域名')}</label>
        <input id="candidate-host" name="candidate-host" defaultValue={project.candidate_host??''}
          readOnly={project.domain_live} placeholder="login.example.org"/>
      </div>
      {project.domain_live && <p>{t('A reservation is active. An instance administrator can release it before the candidate changes.',
        '当前已有占位。更改候选域名前，请由实例管理员释放占位。')}</p>}
    </Form>}
    {(draft||paused)&& project.domain_deadline && !project.domain_live &&
      <p>{t('This check expired. Start another check to continue.','此检查已过期，请重新开始检查。')}</p>}
    {instance && ((draft && !!project.candidate_host && (!project.domain_live || awaitingTxt)) || (paused && (!project.domain_live || awaitingTxt))) &&
      <Form zh={zh} secondary submit={awaitingTxt?t('Replace TXT challenge','更换 TXT 挑战'):draft?t('Reserve domain for 24 hours','占位域名 24 小时'):t('Start same-domain review','开始原域复核')}
        action={start}/>}
    {draft && instance && project.host && <Form zh={zh} secondary submit={t('Release domain reservation','释放域名占位')}
      action={()=>change('/domain/release',{host:project.host,revision:project.domain_revision})}/>}
    {awaitingTxt && <>
      <h3>{t('Verify domain ownership','验证域名所有权')}</h3>
      <p>{t('Publish this record or send all three fields to the person who manages DNS. The instance administrator verifies it.',
        '请发布此记录，或把名称、类型和值交给 DNS 管理员。由实例管理员完成验证。')}</p>
      <p>{t('Point the login host to the instance entry using the A, AAAA or CNAME record provided by the instance administrator.',
        '请按实例管理员提供的 A、AAAA 或 CNAME 记录，将登录域名指向实例入口。')}</p>
      {record ? <>
        <dl><dt>{t('TXT record name','TXT 记录名称')}</dt><dd><code>{record.name}</code></dd>
          <dt>{t('Record type','记录类型')}</dt><dd><code>{record.type}</code></dd></dl>
        <CopyCredential key={project.domain_revision} zh={zh} label={t('TXT record value','TXT 记录值')} value={record.value}/>
      </> : recordStatus==='checking' ? <p role="status">{t('Checking the current TXT record…','正在核对当前 TXT 记录…')}</p>
        : recordStatus==='unavailable' ? <p>{t('Could not check the current TXT record. Refresh domain status to try again.',
          '无法核对当前 TXT 记录，请刷新域名状态后重试。')}</p>
        : <p>{instance
        ? t('The current value is unavailable. Replace the TXT challenge to show a fresh record here.',
            '当前记录值不可用，请更换 TXT 挑战以显示新记录。')
        : t('Ask the instance administrator to replace the TXT challenge. The new record will appear here.',
            '请让实例管理员更换 TXT 挑战。新记录会显示在这里。')}</p>}
      {instance && <Form zh={zh} secondary submit={t('Verify DNS TXT','验证 DNS TXT')}
        action={()=>change('/domain/verify',{})}/>}
    </>}
    {(draft||paused) && project.domain_live && project.domain_verified && <p role="status">
      {t('Domain ownership confirmed. Check the HTTPS route to continue.','域名所有权已确认，请继续验证 HTTPS 路由。')}</p>}
    {instance && (draft||paused) && project.host && project.domain_live && project.domain_verified && <>
      <p>{t('From the public access path, confirm a trusted certificate and a direct HTTPS response on this exact host. Copy the probe response.',
        '请沿公网访问链路确认此域名证书受信且 HTTPS 直接返回探测内容，然后复制响应。')}</p>
      <a href={`https://${project.host}/.well-known/signstead-domain-verify`} target="_blank" rel="noreferrer">{t('Open HTTPS probe','打开 HTTPS 探测')}</a>
      <Form key={project.state+project.host+project.domain_deadline} zh={zh}
        submit={paused?t('Confirm and resume','确认并恢复'):t('Confirm and activate','确认并激活')}
        action={fields=>change(paused?'/domain/resume':'/activate',fields)}>
        <Field name="probe" label={t('Probe response','探测响应')} autocomplete="off"/>
      </Form>
    </>}
    {project.state==='active' && <>
      <a href={project.issuer+'/.well-known/openid-configuration'}>{t('OIDC discovery','OIDC 发现文档')}</a>
      {instance && <Form zh={zh} secondary submit={t('Pause login domain','暂停登录域名')}
        action={()=>change('/domain/pause',{})}>
        <label className="check"><input type="checkbox" required/>
          {t('Pause sign-in and revoke project sessions, pending invitations and protocol credentials.','暂停登录并吊销项目会话、待接受邀请和协议凭据。')}
        </label>
      </Form>}
    </>}
    {(paused||project.state==='retired') && websites.length>0 && <>
      <h3>{t('Websites to notify','待通知的网站')}</h3>
      <ul>{websites.map((name,i)=><li key={i}>{name}</li>)}</ul>
    </>}
  </section>;
}
