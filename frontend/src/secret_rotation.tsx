import { useI18n } from './i18n/context';
import { Fragment, useId, useLayoutEffect, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import { createSecretFieldState, secretMask, type SecretFieldState } from './secret_field_state';
import { Callout, Form, Icon, ReauthCancelledError } from './shared';

export type SecretState = {
  id: string;
  name: string;
  secret_revision: string | null;
  secret_retrievable: boolean;
  previous_secret_expires_at: string | null;
};

export type SecretKind = 'website' | 'mcp-client' | 'mcp-resource';

export type SecretChange = {
  kind: SecretKind;
  id: string;
  revision: string;
  operation: 'rotate' | 'replace_new' | 'revoke_previous';
};

export type RevealSecret = (body: Omit<SecretChange, 'operation'>, isCurrent: () => boolean) => Promise<string>;

export function SecretField({ label, object, kind, active, sessionKey, reveal }: {
  label: string; object: SecretState; kind: SecretKind; active: boolean; sessionKey: string; reveal: RevealSecret;
}) {
  const { t, formatError } = useI18n();
  const inputId = useId();
  const [state, setState] = useState<SecretFieldState>({});
  const [field] = useState(() => createSecretFieldState(setState));
  const { id, secret_revision: revision, secret_retrievable: retrievable } = object;
  useLayoutEffect(() => field.bindVisibility(document), [field, id, revision, sessionKey, active, kind, retrievable]);

  if (!retrievable) return <p className="field-help secret-legacy-note">{t('secretLegacyUnavailable')}</p>;
  const perform = (copy: boolean) => {
    if (revision && !document.hidden) void field.request(copy, isCurrent => reveal({ kind, id, revision }, isCurrent),
      value => navigator.clipboard.writeText(value), error => error instanceof ReauthCancelledError);
  };

  return <div className="field field-full">
    <Label.Root className="field-label" htmlFor={inputId}>{label}</Label.Root>
    <div className="secret-copy-row">
      <input id={inputId} aria-label={label} className={state.revealed ? 'input mono' : 'input mono secret-masked'}
        value={state.revealed ?? secretMask} readOnly autoComplete="off" spellCheck={false} />
      {active && <>
        <button type="button" className="btn btn-secondary btn-sm" disabled={state.pending} onClick={() => perform(true)}>
          {t(state.copyStatus === 'copied' ? 'copied' : 'copySecret')}
        </button>
        <button type="button" className="btn btn-secondary btn-sm" disabled={state.pending}
          aria-pressed={Boolean(state.revealed)} onClick={() => perform(false)}>
          {t(state.revealed ? 'hide' : 'show')}
        </button>
      </>}
    </div>
    {state.revealed && <p className="field-help" role="status">{t('secretAutoMasksIn30Seconds')}</p>}
    {state.copyStatus === 'manual' && <p className="field-help" role="status">{t('copyTheValueManually')}</p>}
    {Boolean(state.error) && <Callout tone="danger" role="alert">{formatError(state.error)}</Callout>}
  </div>;
}

export function SecretRotation({
  object,
  kind,
  active,

  change,
}: {
  object: SecretState;
  kind: SecretKind;
  active: boolean;

  change: (name: string, body: SecretChange) => Promise<void>;
}) {
  const { formatDateTime, t } = useI18n();

  const revision = object.secret_revision;
  if (!revision) return null;
  const expiry = object.previous_secret_expires_at;
  const perform = (operation: SecretChange['operation']) =>
    change(object.name, { kind, id: object.id, revision, operation });

  if (!expiry && !active) return null;

  return (
    <Fragment key={object.secret_revision}>
      {expiry ? (
        <div className="surface-inset secret-rotation-banner">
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
                variant="ghost-danger"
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
                  <span>{t('replaceNewSecretDisclosure')}</span>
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
