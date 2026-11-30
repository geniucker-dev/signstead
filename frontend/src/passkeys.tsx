import { useEffect, useRef, useState } from 'react';
import { api, ApiError, Field, Form, message } from './shared';

type Challenge<T> = {id:string; publicKey:T};
type Key = {id:string; name:string};
type Security = {account:{id:string;email:string};keys:Key[]};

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

async function assertKey(base:string, email?:string, reauthenticate=false, account?:string, before?:()=>Promise<unknown>) {
  const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
    base+'/passkeys/assert/start', {email,reauthenticate,account_id:account});
  await before?.();
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
  const assertion = await credential(() => navigator.credentials.get({publicKey}));
  await api(base+'/passkeys/assert/finish',{id:request.id,credential:assertion});
}

async function addKey(base:string, name:string, account:string, before:()=>Promise<unknown>) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base+'/passkeys/register/start',{account_id:account});
  await before();
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(request.publicKey);
  const registration = await credential(() => navigator.credentials.create({publicKey}));
  await api(base+'/passkeys/register/finish',{id:request.id,name,credential:registration});
}

export function PasskeyLogin({base,zh,done}:{base:string;zh:boolean;done:()=>void|Promise<void>}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [withEmail,setWithEmail]=useState(false);
  if (!available()) return null;
  return <div>
    <Form zh={zh} secondary submit={t('Sign in with a passkey','使用通行密钥登录')} action={async()=>{
      await assertKey(base);
      await done();
    }}/>
    <button type="button" className="secondary" aria-expanded={withEmail} onClick={()=>setWithEmail(!withEmail)}>
      {t('Use email with a passkey','输入邮箱后使用通行密钥')}
    </button>
    {withEmail && <Form zh={zh} secondary submit={t('Continue with passkey','继续使用通行密钥')} action={async fields=>{
      await assertKey(base,fields['passkey-email']);
      await done();
    }}>
      <Field name="passkey-email" type="email" label={t('Passkey email','通行密钥邮箱')} autocomplete="username"/>
    </Form>}
  </div>;
}

export function ConfirmPasskey({base,zh,done}:{base:string;zh:boolean;done:()=>void|Promise<void>}) {
  if (!available()) return null;
  return <Form zh={zh} secondary submit={zh?'使用通行密钥确认':'Confirm with a passkey'} action={async()=>{
    await assertKey(base,undefined,true);
    await done();
  }}/>;
}

export function PasskeySettings({base,zh}:{base:string;zh:boolean}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const [snapshot,setSnapshot]=useState<Security>();
  const [error,setError]=useState<unknown>();
  const [confirm,setConfirm]=useState(false);
  const [confirmed,setConfirmed]=useState(false);
  const [version,setVersion]=useState(0);
  const current=useRef<Security|undefined>(undefined);
  const generation=useRef(0);
  const read=()=>api<Security>(base+'/passkeys');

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

  async function act(action:(account:string,before:()=>Promise<Security>)=>Promise<void>) {
    const initial=current.current;
    if (!initial) return false;
    const started=++generation.current;
    const check=async ()=>{
      const value=await read();
      if (generation.current!==started || value.account.id!==initial.account.id) {
        throw new ApiError(409,'passkey_account_changed');
      }
      return value;
    };
    try {
      await action(initial.account.id,check);
      const value=await check();
      publish(value);
      setError(undefined);
      return true;
    } catch (err) {
      if (generation.current!==started) return false;
      if (err instanceof ApiError && [409,400].includes(err.status)) {
        const value=await read();
        if (generation.current!==started) return false;
        if (value.account.id!==initial.account.id) {
          generation.current++;
          publish(value);
          setConfirm(true);
          setConfirmed(false);
          setVersion(v=>v+1);
          setError(new ApiError(409,'passkey_account_changed'));
          return false;
        }
        if (err.message==='recent_login_required') {
          setConfirm(true);
          setConfirmed(false);
        }
      }
      throw err;
    }
  }

  async function confirmIdentity(action:(account:string,before:()=>Promise<Security>)=>Promise<void>) {
    if (await act(action)) {
      setConfirm(false);
      setConfirmed(true);
    }
  }

  return <section className="panel">
    <h2>{t('Passkeys','通行密钥')}</h2>
    <p>{t('Manage passkeys for this sign-in address. Your password remains available.','管理此登录地址的通行密钥。你仍可使用密码登录。')}</p>
    {snapshot&&<p><strong>{snapshot.account.email}</strong></p>}
    {Boolean(error) && <p role="alert">{message(error,zh)}</p>}
    {snapshot&&<div key={snapshot.account.id}>
      {confirm && <section>
        <h3>{t('Confirm your identity','确认身份')}</h3>
        <Form zh={zh} secondary submit={t('Confirm password','确认密码')} action={fields=>
          confirmIdentity(account=>api(base+'/reauthenticate',{password:fields['security-password'],account_id:account}))}>
          <Field name="security-password" label={t('Current password','当前密码')} type="password" autocomplete="current-password"/>
        </Form>
        {Boolean(snapshot.keys.length) && available() && <Form zh={zh} secondary submit={t('Confirm with a passkey','使用通行密钥确认')}
          action={()=>confirmIdentity((account,before)=>assertKey(base,undefined,true,account,before))}/>}
      </section>}
      {confirmed && <p role="status">{t('Identity confirmed. Retry the change.','身份已确认，请重试变更。')}</p>}
      {snapshot.keys.length===0 && <p>{t('No passkeys registered yet.','尚未登记通行密钥。')}</p>}
      {available() && <Form key={version} zh={zh} disabled={confirm} submit={t('Add passkey','添加通行密钥')} action={async fields=>{
        if (await act((account,before)=>addKey(base,fields['new-passkey-name'],account,before))) {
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
          if (await act(account=>api(base+'/passkeys/change',{id:key.id,account_id:account,name:fields['name-'+key.id]}))) setConfirmed(false);
        }}>
          <Field name={'name-'+key.id} label={t('Passkey name','通行密钥名称')} initial={key.name} maxLength={100}/>
        </Form>
        <Form zh={zh} secondary disabled={confirm} submit={t('Remove passkey','移除通行密钥')} action={async()=>{
          if (await act(account=>api(base+'/passkeys/change',{id:key.id,account_id:account}))) setConfirmed(false);
        }}>
          <label className="check"><input type="checkbox" required/>{t('Confirm removal','确认移除')}</label>
        </Form>
      </li>)}</ul>
    </div>}
  </section>;
}
