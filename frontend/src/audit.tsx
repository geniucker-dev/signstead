import { useEffect, useRef, useState } from 'react';
import { api, Form, message } from './shared';

type Event = {
  id:string; project_id:string|null; action:string; target:string|null; actor:string|null;
  at:string; result:'succeeded'|'denied'|null; correlation_id:string|null;
};
type Result = {events:Event[];next:string|null};

function query(fields: Record<string,string>) {
  return new URLSearchParams(Object.entries(fields).filter(([,value])=>value));
}

export function AuditPanel({path,zh}:{path:string;zh:boolean}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [filters,setFilters]=useState<Record<string,string>>({});
  const [page,setPage]=useState<Result>();
  const [error,setError]=useState<unknown>();
  const request=useRef(0);

  async function load(fields:Record<string,string>,append=false) {
    const id=++request.current;
    const result=await api<Result>(path+'?'+query(fields));
    if(request.current!==id) return;
    setPage(previous=>({events:append?[...(previous?.events??[]),...result.events]:result.events,next:result.next}));
    setError(undefined);
  }

  useEffect(()=>{
    const id=request.current+1;
    void load({}).catch(err=>{if(request.current===id) setError(err);});
    return ()=>{request.current++;};
  },[path]);

  async function download() {
    const id=request.current;
    const result=await api<{events:unknown[]}>(path+'/export?'+query(filters));
    if(request.current!==id) return;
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
      await load(normalized);
      setFilters(normalized);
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
    {page && <>
      <Form zh={zh} secondary submit={t('Export redacted events','导出脱敏事件')} action={download}/>
      {!page.events.length && <p>{t('No events match these filters.','没有符合条件的事件。')}</p>}
      <ul className="rows">{page.events.map(event=><li key={event.id}>
        <strong>{event.action}</strong>{' · '}
        {event.result==='succeeded'?t('Succeeded','成功'):event.result==='denied'?t('Denied','已拒绝'):t('Unknown result','结果未知')}
        <dl>
          <dt>{t('Time','时间')}</dt><dd><time dateTime={event.at}>{new Date(event.at).toLocaleString(zh?'zh-CN':'en')}</time></dd>
          {event.actor && <><dt>{t('Actor','操作者')}</dt><dd>{event.actor}</dd></>}
          {event.target && <><dt>{t('Target','对象')}</dt><dd><code>{event.target}</code></dd></>}
          {event.project_id && <><dt>{t('Project ID','项目 ID')}</dt><dd><code>{event.project_id}</code></dd></>}
          {event.correlation_id && <><dt>{t('Correlation ID','关联 ID')}</dt><dd><code>{event.correlation_id}</code></dd></>}
        </dl>
      </li>)}</ul>
      {page.next && <Form zh={zh} secondary submit={t('Load older events','加载更早事件')}
        action={()=>load({...filters,before:page.next??''},true)}/>}
    </>}
  </section>;
}
