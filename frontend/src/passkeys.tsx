import { useEffect, useState } from 'react';
import { api, ApiError, Field, Form, message } from './shared';

type Challenge<T> = {id:string; publicKey:T};
type Key = {id:string; name:string};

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

async function assertKey(base:string, email?:string, reauthenticate=false) {
  const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
    base+'/passkeys/assert/start', {email,reauthenticate});
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
  const assertion = await credential(() => navigator.credentials.get({publicKey}));
  await api(base+'/passkeys/assert/finish',{id:request.id,credential:assertion});
}

async function addKey(base:string, name:string) {
  const request = await api<Challenge<PublicKeyCredentialCreationOptionsJSON>>(
    base+'/passkeys/register/start',{});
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
  const [keys,setKeys]=useState<Key[]>();
  const [error,setError]=useState<unknown>();
  const [confirm,setConfirm]=useState(false);
  const [confirmed,setConfirmed]=useState(false);
  const [version,setVersion]=useState(0);
  useEffect(()=>{
    let live=true;
    void api<Key[]>(base+'/passkeys').then(items=>{if(live) setKeys(items);})
      .catch(err=>{if(live) setError(err);});
    return ()=>{live=false;};
  },[base]);
  async function change(action:()=>Promise<void>) {
    try {
      await action();
      setKeys(await api<Key[]>(base+'/passkeys'));
      setConfirmed(false);
    } catch (err) {
      if (err instanceof ApiError && err.message==='recent_login_required') {
        setConfirm(true);
        setConfirmed(false);
      }
      throw err;
    }
  }
  function finishConfirmation() {
    setConfirm(false);
    setConfirmed(true);
  }
  return <section className="panel">
    <h2>{t('Passkeys','通行密钥')}</h2>
    <p>{t('Manage passkeys for this sign-in address. Your password remains available.','管理此登录地址的通行密钥。你仍可使用密码登录。')}</p>
    {Boolean(error) && <p role="alert">{message(error,zh)}</p>}
    {confirm && <section>
      <h3>{t('Confirm your identity','确认身份')}</h3>
      <Form zh={zh} secondary submit={t('Confirm password','确认密码')} action={async fields=>{
        await api(base+'/reauthenticate',{password:fields['security-password']});
        finishConfirmation();
      }}>
        <Field name="security-password" label={t('Current password','当前密码')} type="password" autocomplete="current-password"/>
      </Form>
      {Boolean(keys?.length) && <ConfirmPasskey base={base} zh={zh} done={finishConfirmation}/>}
    </section>}
    {confirmed && <p role="status">{t('Identity confirmed. Retry the change.','身份已确认，请重试变更。')}</p>}
    {keys && <>
      {keys.length===0 && <p>{t('No passkeys registered yet.','尚未登记通行密钥。')}</p>}
      {available() && <Form key={version} zh={zh} submit={t('Add passkey','添加通行密钥')} action={async fields=>{
        await change(()=>addKey(base,fields['new-passkey-name']));
        setVersion(v=>v+1);
      }}>
        <Field name="new-passkey-name" label={t('New passkey name','新通行密钥名称')} maxLength={100}/>
      </Form>}
      {!available() && <p>{t('This browser does not support passkey registration.','此浏览器不支持登记通行密钥。')}</p>}
      <ul className="rows">{keys.map(key=><li key={key.id}>
        <h3>{key.name}</h3>
        <Form zh={zh} secondary submit={t('Rename passkey','重命名通行密钥')} action={fields=>
          change(()=>api(base+'/passkeys/change',{id:key.id,name:fields['name-'+key.id]}))}>
          <Field name={'name-'+key.id} label={t('Passkey name','通行密钥名称')} initial={key.name} maxLength={100}/>
        </Form>
        <Form zh={zh} secondary submit={t('Remove passkey','移除通行密钥')} action={()=>
          change(()=>api(base+'/passkeys/change',{id:key.id}))}>
          <label className="check"><input type="checkbox" required/>{t('Confirm removal','确认移除')}</label>
        </Form>
      </li>)}</ul>
    </>}
  </section>;
}
