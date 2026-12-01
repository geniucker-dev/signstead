import { useI18n } from './i18n/context';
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

  change,
}: {
  object: SecretState;
  kind: Kind;
  active: boolean;

  change: (name: string, body: SecretChange) => Promise<void>;
}) {
  const { formatDateTime, t } = useI18n();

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
              {t('secretRotationInProgress')}
            </strong>
            <p className="field-help">
              {t('previousSecretExpires')}{' '}
              <time dateTime={expiry}>
                {formatDateTime(expiry, {
                  dateStyle: 'medium',
                  timeStyle: 'long',
                })}
              </time>
            </p>
          </div>
          {active && (
            <>
              <Form
                variant="danger-outline"
                size="sm"
                submit={t('revokePreviousSecret')}
                action={() => perform('revoke_previous')}
              >
                <label className="check-row">
                  <input required type="checkbox" />
                  <span>
                    {t('stopAcceptingThePreviousSecretImmediately')}
                  </span>
                </label>
              </Form>
              <details className="disclosure">
                <summary>
                  <span>{t('lostTheNewSecret')}</span>
                  <Icon name="chevron-down" size={16} />
                </summary>
                <div className="disclosure-body">
                  <Form
                    variant="secondary"
                    size="sm"
                    submit={t('replaceNewSecret')}
                    action={() => perform('replace_new')}
                  >
                    <label className="check-row">
                      <input required type="checkbox" />
                      <span>
                        {t('invalidateTheNewSecretJustIssuedThePreviousSecretKeeps')}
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
            <span>{t('rotateSecret')}</span>
            <Icon name="chevron-down" size={16} />
          </summary>
          <div className="disclosure-body">
            <Form
              variant="secondary"
              size="sm"
              submit={t('rotateSecret')}
              action={() => perform('rotate')}
            >
              <label className="check-row">
                <input required type="checkbox" />
                <span>
                  {t('issueANewSecretAndKeepAcceptingThePreviousOne')}
                </span>
              </label>
            </Form>
          </div>
        </details>
      )}
    </Fragment>
  );
}
