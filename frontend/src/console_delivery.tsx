import { useEffect, useState, type ReactNode } from 'react';
import { api, ApiError, Delivery } from './shared';

export type DeliverySession = {email:string;current_session_id:string};

export function ReviewedDelivery({path,session,requiresActive=false,title,children,zh,close,lose}:{
  path:string;session:DeliverySession;requiresActive?:boolean;title:string;children:ReactNode;zh:boolean;
  close:()=>void;lose:(error:unknown)=>void;
}) {
  const [phase,setPhase]=useState<'checking'|'ready'|'unavailable'>('checking');
  const [attempt,setAttempt]=useState(0);
  const t=(en:string,cn:string)=>zh?cn:en;
  useEffect(()=>{
    let live=true;
    let busy=false;
    let unavailable=false;
    async function check(hide=false) {
      if (!live) return;
      if (hide && !unavailable) setPhase('checking');
      if (busy) return;
      busy=true;
      try {
        const current=await api<DeliverySession & {state:string|null}>(path);
        if (!live) return;
        if (current.email!==session.email || current.current_session_id!==session.current_session_id) {
          live=false;
          lose(new ApiError(409,'security_session_changed'));
        } else if (requiresActive && current.state!=='active') {
          live=false;
          lose(new ApiError(409,'delivery_project_inactive'));
        } else if (!unavailable) setPhase('ready');
      } catch (error) {
        if (!live) return;
        if (error instanceof ApiError && error.status<500) {
          live=false;
          lose(error);
        } else {
          unavailable=true;
          setPhase('unavailable');
        }
      } finally {
        busy=false;
      }
    }
    const focus=()=>void check(true);
    const timer=window.setInterval(()=>void check(),2000);
    window.addEventListener('focus',focus);
    void check();
    return ()=>{
      live=false;
      window.removeEventListener('focus',focus);
      window.clearInterval(timer);
    };
  },[path,session.email,session.current_session_id,requiresActive,attempt]);
  return <Delivery title={phase==='ready'?title:t('Issued, awaiting verification','已签发，等待核对')} close={close}
    closeLabel={phase==='ready'?t('Done','完成'):t('Discard delivery','放弃交付')}>
    {phase==='ready'?children:phase==='checking'
      ? <p role="status">{t('Checking your current access…','正在核对当前权限…')}</p>
      : <>
        <p role="status">{t('The credential was issued. Your access could not be checked.','凭据已签发，暂时无法核对当前权限。')}</p>
        <button type="button" className="secondary" onClick={()=>{
          setPhase('checking');
          setAttempt(value=>value+1);
        }}>{t('Retry access check','重试权限核对')}</button>
      </>}
  </Delivery>;
}
