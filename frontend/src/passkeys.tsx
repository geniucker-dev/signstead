import { useEffect, useRef, useState } from 'react';
import { api, ApiError, Field, Form, message } from './shared';

type Challenge<T> = {id:string; publicKey:T};
type Key = {id:string; name:string};
type SessionContext = {account_id:string;current_session_id:string};
type Session = {id:string;current:boolean;last_seen:string;expires_at:string};
type Security = {account:{id:string;email:string};keys:Key[];sessions:Session[]};
const currentSession=(value:Security)=>value.sessions.find(session=>session.current)?.id;

function contextChange(initial:Security,value:Security) {
  if (value.account.id!==initial.account.id) return 'passkey_account_changed';
  if (currentSession(value)!==currentSession(initial)) return 'security_session_changed';
  return undefined;
}

function available() {
  return window.isSecureContext && typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.prototype.toJSON === 'function' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function';
}

async function credential(action: () => Promise<Credential|null>) {
  try {
    const result = await action();
    if (result instanceof PublicKeyCredential) return result.toJSON();
  } catch (error) {
    if (!(error instanceof DOMException)) throw error;
    if (error.name === 'InvalidStateError') throw new ApiError(400,'passkey_duplicate');
  }
  throw new ApiError(400,'passkey_cancelled');
}

async function assertKey(base:string, {email, reauthenticate=false, context, before, websiteTransaction}:{
  email?:string; reauthenticate?:boolean; context?:SessionContext;
  before?:()=>Promise<unknown>; websiteTransaction?:string;
}={}) {
  const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
    base+'/passkeys/assert/start', {email,reauthenticate,...context});
  await before?.();
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
  const assertion = await credential(() => navigator.credentials.get({publicKey}));
  return api<{review:string}|undefined>(base+'/passkeys/assert/finish',
    {id:request.id,credential:assertion,...context,website_transaction:websiteTransaction});
}

async function addKey(base:string, name:string, context:SessionContext, before:()=>Promise<unknown>) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base+'/passkeys/register/start',context);
  await before();
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(request.publicKey);
  const registration = await credential(() => navigator.credentials.create({publicKey}));
  await api(base+'/passkeys/register/finish',{id:request.id,name,credential:registration,...context});
}

export function PasskeyLogin({base,zh,done,disabled=false,canSubmit,websiteTransaction}:{
  base:string; zh:boolean; done:(result?:{review:string})=>void|Promise<void>;
  disabled?:boolean; canSubmit?:()=>boolean; websiteTransaction?:string;
}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [withEmail,setWithEmail]=useState(false);
  if (!available()) return null;
  return <div>
    <Form zh={zh} secondary disabled={disabled} submit={t('Sign in with a passkey','使用通行密钥登录')} action={async()=>{
      if (canSubmit && !canSubmit()) return;
      await done(await assertKey(base,{websiteTransaction}));
    }}/>
    <button type="button" className="secondary" disabled={disabled} aria-expanded={withEmail} onClick={()=>setWithEmail(!withEmail)}>
      {t('Use email with a passkey','输入邮箱后使用通行密钥')}
    </button>
    {withEmail && <Form zh={zh} secondary disabled={disabled} submit={t('Continue with passkey','继续使用通行密钥')} action={async fields=>{
      if (canSubmit && !canSubmit()) return;
      await done(await assertKey(base,{email:fields['passkey-email'],websiteTransaction}));
    }}>
      <Field name="passkey-email" type="email" label={t('Passkey email','通行密钥邮箱')} autocomplete="username"/>
    </Form>}
  </div>;
}

export function ConfirmPasskey({base,zh,done}:{base:string;zh:boolean;done:()=>void|Promise<void>}) {
  if (!available()) return null;
  return <Form zh={zh} secondary submit={zh?'使用通行密钥确认':'Confirm with a passkey'} action={async()=>{
    await assertKey(base,{reauthenticate:true});
    await done();
  }}/>;
}

export function AccountSecurity({base,zh}:{base:string;zh:boolean}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [snapshot,setSnapshot]=useState<Security>();
  const [error,setError]=useState<unknown>();
  const [confirm,setConfirm]=useState(false);
  const [confirmed,setConfirmed]=useState(false);
  const [version,setVersion]=useState(0);
  const current=useRef<Security|undefined>(undefined);
  const generation=useRef(0);
  const read=()=>api<Security>(base+'/passkeys');
  const signInPath=base==='/api/console'?'/console':'/login';

  function publish(value:Security) {
    current.current=value;
    setSnapshot(value);
  }

  useEffect(()=>{
    const started=++generation.current;
    void read().then(value=>{if (generation.current===started) publish(value);})
      .catch(err=>{if (generation.current===started) setError(err);});
    return ()=>{generation.current++;current.current=undefined;};
  },[base]);

  async function act(action:(before:()=>Promise<Security>)=>Promise<void>,signOut=false) {
    const initial=current.current;
    if (!initial) return false;
    const started=++generation.current;
    const check=async ()=>{
      const value=await read();
      const change=contextChange(initial,value);
      if (generation.current!==started || change) {
        throw new ApiError(409,change??'security_session_changed');
      }
      return value;
    };
    try {
      await action(check);
      if (signOut) {
        if (generation.current===started) location.replace(signInPath);
        return true;
      }
      const value=await check();
      publish(value);
      setError(undefined);
      return true;
    } catch (err) {
      if (generation.current!==started) return false;
      if (err instanceof ApiError && err.message==='authentication_required') {
        location.replace(signInPath);
        return false;
      }
      if (err instanceof ApiError && [409,400].includes(err.status)) {
        const value=await read();
        if (generation.current!==started) return false;
        const change=contextChange(initial,value);
        if (change) {
          generation.current++;
          publish(value);
          setConfirm(true);
          setConfirmed(false);
          setVersion(v=>v+1);
          setError(new ApiError(409,change));
          return false;
        }
        if (err.message==='recent_login_required') {
          setConfirm(true);
          setConfirmed(false);
          return false;
        }
      }
      throw err;
    }
  }

  async function confirmIdentity(action:(before:()=>Promise<Security>)=>Promise<void>) {
    if (await act(action)) {
      setConfirm(false);
      setConfirmed(true);
    }
  }

  const date=(value:string)=>new Date(value).toLocaleString(zh?'zh-CN':'en',{dateStyle:'medium',timeStyle:'medium'});
  const sessionId=snapshot && currentSession(snapshot);
  const context=snapshot && sessionId && {account_id:snapshot.account.id,current_session_id:sessionId};
  const consoleAccount=base==='/api/console';

  return <section className="panel">
    <h2>{t('Sign-in and security','登录与安全')}</h2>
    {snapshot&&<p><strong>{snapshot.account.email}</strong></p>}
    {Boolean(error) && <p role="alert">{message(error,zh)}</p>}
    {snapshot&&context&&<div key={context.account_id+'/'+context.current_session_id}>
      {confirm && <section>
        <h3>{t('Confirm your identity','确认身份')}</h3>
        <Form zh={zh} secondary submit={t('Confirm password','确认密码')} action={fields=>
          confirmIdentity(()=>api(base+'/reauthenticate',{password:fields['security-password'],...context}))}>
          <Field name="security-password" label={t('Current password','当前密码')} type="password" autocomplete="current-password"/>
        </Form>
        {Boolean(snapshot.keys.length) && available() && <Form zh={zh} secondary submit={t('Confirm with a passkey','使用通行密钥确认')}
          action={()=>confirmIdentity(async before=>{await assertKey(base,{reauthenticate:true,context,before});})}/>}
      </section>}
      {confirmed && <p role="status">{t('Identity confirmed. Retry the change.','身份已确认，请重试变更。')}</p>}
        <h3>{t('Signed-in sessions','登录会话')}</h3>
        {!consoleAccount && <p>{t('Ending a session also ends its website authorization codes and access tokens. Connected apps and website sessions are managed separately.',
          '结束会话也会使它的网站授权码和访问令牌失效。已连接的应用和网站会话分别管理。')}</p>}
        <ul className="rows">{snapshot.sessions.map(session=><li key={session.id}>
          <h4>{session.current?t('This session','当前会话'):t('Other session','其他会话')}</h4>
          <dl>
            <dt>{t('Last active','最后活动')}</dt><dd><time dateTime={session.last_seen}>{date(session.last_seen)}</time></dd>
            <dt>{t('Expires','失效时间')}</dt><dd><time dateTime={session.expires_at}>{date(session.expires_at)}</time></dd>
          </dl>
          <Form zh={zh} secondary submit={session.current?t('Sign out of this session','退出当前会话'):t('End this session','结束此会话')}
            action={async()=>{ await act(()=>api(base+'/sessions/revoke',{...context,id:session.id}),session.current); }}/>
        </li>)}</ul>
        <h3>{t('Password','密码')}</h3>
        <p>{consoleAccount
          ? t('Changing your password signs you out of all console sessions and cancels your recovery link. Your passkeys remain available.',
            '修改密码会退出你的所有控制台会话，并作废你的恢复链接。通行密钥仍可使用。')
          : t('Changing your password signs you out of all sessions in this project, cancels your recovery link and pending sign-ins tied to your account, and disconnects its connected apps. Your passkeys stay available. Websites manage their own sessions.',
            '修改密码会退出你在本项目的所有会话，作废恢复链接和已绑定到你账号的待用登录授权，并断开已连接的应用。通行密钥仍可使用。网站自行管理其会话。')}</p>
        <Form zh={zh} disabled={confirm} submit={t('Change password','修改密码')} action={async fields=>{
          if (fields['new-account-password']!==fields['repeat-account-password']) throw new ApiError(400,'password_mismatch');
          await act(()=>api(base+'/password',{...context,password:fields['new-account-password']}),true);
        }}>
          <Field name="new-account-password" type="password" label={t('New password','新密码')} autocomplete="new-password" minLength={12} maxLength={1024}/>
          <Field name="repeat-account-password" type="password" label={t('Confirm new password','确认新密码')} autocomplete="new-password" minLength={12} maxLength={1024}/>
        </Form>
      <h3>{t('Passkeys','通行密钥')}</h3>
      <p>{t('Manage passkeys for this sign-in address. Your password remains available.','管理此登录地址的通行密钥。你仍可使用密码登录。')}</p>
      {snapshot.keys.length===0 && <p>{t('No passkeys registered yet.','尚未登记通行密钥。')}</p>}
      {available() && <Form key={version} zh={zh} disabled={confirm} submit={t('Add passkey','添加通行密钥')} action={async fields=>{
        if (await act(before=>addKey(base,fields['new-passkey-name'],context,before))) {
          setVersion(v=>v+1);
          setConfirmed(false);
        }
      }}>
        <Field name="new-passkey-name" label={t('New passkey name','新通行密钥名称')} maxLength={100}/>
      </Form>}
      {!available() && <p>{t('This browser does not support passkey registration.','此浏览器不支持登记通行密钥。')}</p>}
      <ul className="rows">{snapshot.keys.map(key=><li key={key.id}>
        <h3>{key.name}</h3>
        <Form zh={zh} secondary disabled={confirm} submit={t('Rename passkey','重命名通行密钥')} action={async fields=>{
          if (await act(()=>api(base+'/passkeys/change',{id:key.id,...context,name:fields['name-'+key.id]}))) setConfirmed(false);
        }}>
          <Field name={'name-'+key.id} label={t('Passkey name','通行密钥名称')} initial={key.name} maxLength={100}/>
        </Form>
        <Form zh={zh} secondary disabled={confirm} submit={t('Remove passkey','移除通行密钥')} action={async()=>{
          if (await act(()=>api(base+'/passkeys/change',{id:key.id,...context}))) setConfirmed(false);
        }}>
          <label className="check"><input type="checkbox" required/>{t('Confirm removal','确认移除')}</label>
        </Form>
      </li>)}</ul>
    </div>}
  </section>;
}
