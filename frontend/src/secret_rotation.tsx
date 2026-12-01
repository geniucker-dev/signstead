import { Fragment } from 'react';
import { Form, Icon } from './shared';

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

export function SecretRotation({
  object,
  kind,
  active,
  zh,
  change,
}: {
  object: SecretState;
  kind: Kind;
  active: boolean;
  zh: boolean;
  change: (name: string, body: SecretChange) => Promise<void>;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const expiry = object.previous_secret_expires_at;
  const perform = (operation: SecretChange['operation']) =>
    change(object.name, { kind, id: object.id, revision: object.secret_revision, operation });

  if (!expiry && !active) return null;

  return (
    <Fragment key={object.secret_revision}>
      {expiry ? (
        <div className="surface-inset">
          <div>
            <strong style={{ fontSize: 'var(--text-sm)' }}>
              {t('Secret rotation in progress', '密钥轮换过渡期')}
            </strong>
            <p className="field-help">
              {t('Previous secret expires', '旧密钥到期时间')}{' '}
              <time dateTime={expiry}>
                {new Date(expiry).toLocaleString(zh ? 'zh-CN' : 'en', {
                  dateStyle: 'medium',
                  timeStyle: 'long',
                })}
              </time>
            </p>
          </div>
          {active && (
            <>
              <Form
                zh={zh}
                variant="danger-outline"
                size="sm"
                submit={t('Revoke previous secret', '撤销旧密钥')}
                action={() => perform('revoke_previous')}
              >
                <label className="check-row">
                  <input required type="checkbox" />
                  <span>
                    {t('Stop accepting the previous secret immediately.', '立即停止接受旧密钥。')}
                  </span>
                </label>
              </Form>
              <details className="disclosure">
                <summary>
                  <span>{t('Lost the new secret?', '新密钥未保存？')}</span>
                  <Icon name="chevron-down" size={16} />
                </summary>
                <div className="disclosure-body">
                  <Form
                    zh={zh}
                    variant="secondary"
                    size="sm"
                    submit={t('Replace new secret', '替换新密钥')}
                    action={() => perform('replace_new')}
                  >
                    <label className="check-row">
                      <input required type="checkbox" />
                      <span>
                        {t(
                          'Invalidate the new secret just issued. The previous secret keeps its original expiration time.',
                          '让刚签发的新密钥立即失效。旧密钥保留原到期时间。',
                        )}
                      </span>
                    </label>
                  </Form>
                </div>
              </details>
            </>
          )}
        </div>
      ) : (
        <details className="disclosure">
          <summary>
            <span>{t('Rotate secret', '轮换密钥')}</span>
            <Icon name="chevron-down" size={16} />
          </summary>
          <div className="disclosure-body">
            <Form
              zh={zh}
              variant="secondary"
              size="sm"
              submit={t('Rotate secret', '轮换密钥')}
              action={() => perform('rotate')}
            >
              <label className="check-row">
                <input required type="checkbox" />
                <span>
                  {t(
                    'Issue a new secret and keep accepting the previous one for 24 hours.',
                    '签发新密钥，并继续接受旧密钥 24 小时。',
                  )}
                </span>
              </label>
            </Form>
          </div>
        </details>
      )}
    </Fragment>
  );
}
