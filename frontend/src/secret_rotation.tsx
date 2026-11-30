import { Fragment } from 'react';
import { Form } from './shared';

export type SecretState = {
  id: string;
  name: string;
  secret_revision: string;
  previous_secret_expires_at: string | null;
};
type Kind = 'website' | 'mcp-client' | 'mcp-resource';
export type SecretChange = {
  kind: Kind;
  id: string;
  revision: string;
  operation: 'rotate' | 'replace_new' | 'revoke_previous';
};

export function SecretRotation({object,kind,active,zh,change}:{
  object:SecretState;
  kind:Kind;
  active:boolean;
  zh:boolean;
  change:(name:string,body:SecretChange)=>Promise<void>;
}) {
  const t=(en:string,cn:string)=>zh?cn:en;
  const expiry=object.previous_secret_expires_at;
  const perform=(operation:SecretChange['operation'])=>
    change(object.name,{kind,id:object.id,revision:object.secret_revision,operation});

  return <Fragment key={object.secret_revision}>
    {expiry && <p>{t('Previous secret expires','旧密钥到期时间')}{' '}
      <time dateTime={expiry}>{new Date(expiry).toLocaleString(zh?'zh-CN':'en',{dateStyle:'medium',timeStyle:'long'})}</time>
    </p>}
    {active && (expiry ? <>
      <Form zh={zh} secondary submit={t('Revoke previous secret','撤销旧密钥')} action={()=>perform('revoke_previous')}>
        <label className="check"><input required type="checkbox"/>
          {t('Stop accepting the previous secret immediately.','立即停止接受旧密钥。')}</label>
      </Form>
      <details>
        <summary>{t('Lost the new secret?','新密钥未保存？')}</summary>
        <Form zh={zh} secondary submit={t('Replace new secret','替换新密钥')} action={()=>perform('replace_new')}>
          <label className="check"><input required type="checkbox"/>
            {t('Invalidate the new secret just issued. The previous secret keeps its original expiration time.',
              '让刚签发的新密钥立即失效。旧密钥保留原到期时间。')}</label>
        </Form>
      </details>
    </> : <Form zh={zh} secondary submit={t('Rotate secret','轮换密钥')} action={()=>perform('rotate')}>
      <label className="check"><input required type="checkbox"/>
        {t('Issue a new secret and keep accepting the previous one for 24 hours.','签发新密钥，并继续接受旧密钥 24 小时。')}</label>
    </Form>)}
  </Fragment>;
}
