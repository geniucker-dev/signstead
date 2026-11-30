import { useEffect, useRef, useState } from 'react';
import { api, Form, message } from './shared';

type Event = {
  id:string; project_id:string|null; action:string; target:string|null; actor:string|null;
  scope_change:{resource:string;kind:'member'|'group';subject:string;scope:string}|null;
  at:string; result:'succeeded'|'denied'|null; correlation_id:string|null;
};
type Result = {events:Event[];next:string|null};
type View = Result & {filters:Record<string,string>;revision:number};

function query(fields: Record<string,string>) {
  return new URLSearchParams(Object.entries(fields).filter(([,value])=>value));
}

export function AuditPanel({path,zh}:{path:string;zh:boolean}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [view,setView]=useState<View>();
  const [filtering,setFiltering]=useState(false);
  const [error,setError]=useState<unknown>();
  const revision=useRef(0);
  const pendingFilter=useRef(false);

  async function applyFilters(filters:View['filters']) {
    const id=++revision.current;
    pendingFilter.current=true;
    setFiltering(true);
    try {
      const result=await api<Result>(path+'?'+query(filters));
      if(revision.current===id) {
        setView({...result,filters,revision:id});
        setError(undefined);
      }
    } catch(err) {
      if(revision.current===id) throw err;
    } finally {
      if(revision.current===id) {
        pendingFilter.current=false;
        setFiltering(false);
      }
    }
  }

  useEffect(()=>{
    setView(undefined);
    setError(undefined);
    const id=revision.current+1;
    void applyFilters({}).catch(err=>{if(revision.current===id) setError(err);});
    return ()=>{revision.current++;};
  },[path]);

  async function loadOlder() {
    if(!view?.next || pendingFilter.current) return;
    const id=revision.current;
    try {
      const result=await api<Result>(path+'?'+query({...view.filters,before:view.next}));
      if(revision.current===id) {
        setView(current=>current===view?{...view,events:[...view.events,...result.events],next:result.next}:current);
      }
    } catch(err) {
      if(revision.current===id) throw err;
    }
  }

  async function download() {
    if(!view || pendingFilter.current) return;
    const id=revision.current;
    const result=await api<{events:unknown[]}>(path+'/export?'+query(view.filters));
    if(revision.current!==id) return;
    const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));
    const link=document.createElement('a');
    link.href=url;
    link.download='signstead-audit.json';
    link.click();
    window.setTimeout(()=>URL.revokeObjectURL(url),1000);
  }

  return <section className="panel">
    <Form zh={zh} submit={t('Filter events','筛选事件')} action={async fields=>{
      const normalized=Object.fromEntries(Object.entries(fields).map(([key,value])=>[key,value.trim()]));
      await applyFilters(normalized);
    }}>
      <label className="field">{t('Action prefix','动作前缀')}<input name="action" maxLength={100}/></label>
      <label className="field">{t('Result','结果')}<select name="result">
        <option value="">{t('All results','全部结果')}</option>
        <option value="succeeded">{t('Succeeded','成功')}</option>
        <option value="denied">{t('Denied','已拒绝')}</option>
        <option value="unknown">{t('Unknown','未知')}</option>
      </select></label>
      <label className="field">{t('From date (UTC)','起始日期（UTC）')}<input name="from" type="date"/></label>
      <label className="field">{t('Through date (UTC)','截止日期（UTC）')}<input name="through" type="date"/></label>
      <label className="field">{t('Correlation ID','关联 ID')}<input name="correlation" maxLength={36}/></label>
    </Form>
    {Boolean(error)&&<p role="alert">{message(error,zh)}</p>}
    {view && <>
      <Form key={'export-'+view.revision} zh={zh} secondary disabled={filtering} submit={t('Export redacted events','导出脱敏事件')} action={download}/>
      {!view.events.length && <p>{t('No events match these filters.','没有符合条件的事件。')}</p>}
      <ul className="rows">{view.events.map(event=><li key={event.id}>
        <strong>{event.action}</strong>{' · '}
        {event.result==='succeeded'?t('Succeeded','成功'):event.result==='denied'?t('Denied','已拒绝'):t('Unknown result','结果未知')}
        <dl>
          <dt>{t('Time','时间')}</dt><dd><time dateTime={event.at}>{new Date(event.at).toLocaleString(zh?'zh-CN':'en')}</time></dd>
          {event.actor && <><dt>{t('Actor','操作者')}</dt><dd>{event.actor}</dd></>}
          {event.target && !event.scope_change && <><dt>{t('Target','对象')}</dt><dd><code>{event.target}</code></dd></>}
          {event.scope_change && <>
            <dt>{t('Resource ID','资源 ID')}</dt><dd><code>{event.scope_change.resource}</code></dd>
            <dt>{event.scope_change.kind==='member'?t('Member ID','成员 ID'):t('Group ID','群组 ID')}</dt>
            <dd><code>{event.scope_change.subject}</code></dd>
            <dt>{t('Scope','权限范围')}</dt><dd><code>{event.scope_change.scope}</code></dd>
          </>}
          {event.project_id && <><dt>{t('Project ID','项目 ID')}</dt><dd><code>{event.project_id}</code></dd></>}
          {event.correlation_id && <><dt>{t('Correlation ID','关联 ID')}</dt><dd><code>{event.correlation_id}</code></dd></>}
        </dl>
      </li>)}</ul>
      {view.next && <Form key={'older-'+view.revision} zh={zh} secondary disabled={filtering} submit={t('Load older events','加载更早事件')} action={loadOlder}/>}
    </>}
  </section>;
}
