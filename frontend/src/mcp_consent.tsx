import { ConsentTrust } from './consent-trust';
import { useI18n } from './i18n/context';
import { useEffect, useState } from 'react';
import {
  api,
  ApiError,
  Callout,
  Form,
  Field,
  Icon,
  PasswordField,
  Topbar,
} from './shared';
import { hasPasskeySupport, isPasskeyPreferred, PasskeyLogin, useConditionalPasskeyLogin } from './passkeys';
import { usePendingAuthorization, type PendingAuthorizationPreload } from './pending-authorization';
import type { ApplicationScope } from './applications';

const projectApi = '/api/project';
export type OidcScope = 'openid' | 'profile' | 'email';

export type Consent = {
  status: 'login' | 'consent' | 'unavailable';
  client: string;
  resource: string;
  uri: string;
  callback: string;
  project: string;
  offline: boolean;
  share_email: boolean;
  oidc_scopes?: OidcScope[];
  email?: string;
  review?: string;
  scopes?: ApplicationScope[];
};

export function clientIdTokenText(
  t: ReturnType<typeof useI18n>['t'],
  client: string,
  email: string,
  oidcScopes: OidcScope[],
  combined: boolean,
): string {
  const hasProfile = oidcScopes.includes('profile');
  const hasEmail = oidcScopes.includes('email');
  if (combined) {
    if (hasProfile && hasEmail) return t('sharedClientIdTokenProfileEmail', { client, email });
    if (hasEmail) return t('sharedClientIdTokenEmail', { client, email });
    if (hasProfile) return t('sharedClientIdTokenProfile', { client });
    return t('sharedClientIdToken', { client });
  }
  if (hasProfile && hasEmail) return t('clientIdTokenProfileEmailDisclosure', { client, email });
  if (hasEmail) return t('clientIdTokenEmailDisclosure', { client, email });
  if (hasProfile) return t('clientIdTokenProfileDisclosure', { client });
  return t('clientIdTokenDisclosure', { client });
}

function AccountDisclosure({ request, t }: { request: Consent; t: ReturnType<typeof useI18n>['t'] }) {
  const { client, resource, email, oidc_scopes: oidcScopes = [], share_email: shareEmail } = request;
  if (request.status !== 'consent' || !email) return null;
  const hasOidc = oidcScopes.length > 0;
  if (shareEmail && hasOidc) {
    return (
      <Callout tone="info" title={t('sharedAccountDetailsTitle')}>
        <ul className="consent-disclosure-list">
          <li>{t('sharedResourceAccessTokenEmail', { client, resource, email })}</li>
          <li>{clientIdTokenText(t, client, email, oidcScopes, true)}</li>
        </ul>
      </Callout>
    );
  }
  if (hasOidc) return <Callout tone="info">{clientIdTokenText(t, client, email, oidcScopes, false)}</Callout>;
  if (shareEmail) return <Callout tone="info">{t('resourceEmailDisclosure', { client, resource, email })}</Callout>;
  return null;
}

export default function McpConsent({ projectName, transaction, requestPath, preload }: {
  projectName: Promise<string>;
  transaction: string | null;
  requestPath: string;
  preload?: PendingAuthorizationPreload<Consent>;
}) {
  const { formatError, t } = useI18n();
  const path = projectApi + '/mcp/consent';
  const pending = usePendingAuthorization(requestPath, preload);
  const { request, error, failed, checking, blocked, refresh } = pending;
  const [project, setProject] = useState('');
  useEffect(() => {
    let current = true;
    void projectName.then(name => { if (current) setProject(name); }).catch(() => {});
    return () => { current = false; };
  }, [projectName]);

  const passkeyPreferred = hasPasskeySupport() && isPasskeyPreferred();
  const [conditionalError, setConditionalError] = useState<unknown>();
  const conditional = useConditionalPasskeyLogin({
    base: projectApi, enabled: Boolean(request && !failed && request.status === 'login'),
    canSubmit: pending.canSubmit, canFinish: pending.canFinishPasskey, done: refresh, onError: error => setConditionalError(() => error),
  });

  async function act(action: () => Promise<void>) {
    if (!pending.canSubmit()) return;
    try {
      await action();
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      if (err.message === 'invalid_authorization') pending.fail(err);
      else if (err.message === 'authorization_context_changed') refresh();
      else throw err;
    }
  }

  function decide(allow: boolean, offline = false) {
    return act(async () => {
      const response = await api<{ location: string }>(path, {
        transaction,
        allow,
        offline,
        review: request?.review,
      }, { isCurrent: pending.canSubmit });
      location.assign(response.location);
    });
  }

  return (
    <>
      <Topbar auth projectName={request?.project || project || undefined} />
      <main className="auth-stage">
        <section className="auth-card auth-card-consent">
          <div className="auth-header">
            <h1>
              {request
                ? t('connectClient', { client: request.client })
                : t('connectAnMCPClient')}
            </h1>
            {request && (
              <p className="card-description">
                {t('reviewTheRequestingClientTargetResourceAndExactPermissionsBefore')}
              </p>
            )}
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {failed
                ? t('thisMCPRequestHasExpiredOrChangedStartAgainFrom')
                : formatError(error)}
            </Callout>
          )}

          {checking && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">
                {t('checkingSignIn')}
              </div>
            </div>
          )}

          {Boolean(error) && !failed && (
            <button type="button" className="btn btn-secondary btn-full" onClick={refresh}>
              <Icon name="refresh" size={16} />
              {t('retrySignInCheck')}
            </button>
          )}

          {request && !failed && (
            <>
              <ConsentTrust client={request.client} target={request.resource} targetLabel={t('targetResource')}
                uri={request.uri} callback={request.callback} email={request.email} />

              {request.scopes && (
                <div className="consent-scopes">
                  <h2>
                    {t('requestedOperations')}
                  </h2>
                  <ul className="scope-list">
                    {request.scopes.map(item => (
                      <li className="scope-item" key={item.scope}>
                        <span>{item.description}</span>
                        <code>{item.scope}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {request.status === 'login' && (
                <>
                  <Callout tone="info">
                    {t('signInToReviewThisConnectionRequest')}
                  </Callout>
                  <PasskeyLogin
                    preferred={passkeyPreferred}
                    beforeAssert={conditional.abort}
                    error={conditionalError}
                    onClearError={() => setConditionalError(undefined)}
                    base={projectApi}
                    disabled={blocked}
                    canSubmit={pending.canSubmit}
                    canFinish={pending.canFinishPasskey}
                    done={refresh}
                  />
                  {hasPasskeySupport() && (
                    <div className="or-divider">
                      <span>{t('orSignInWithPassword')}</span>
                    </div>
                  )}
                  <Form
                    variant={passkeyPreferred ? 'secondary' : 'primary'}
                    fullWidth
                    disabled={blocked}
                    submit={t('signIn')}
                    action={async fields => {
                      setConditionalError(undefined);
                      await conditional.abort();
                      if (!pending.canSubmit()) return;
                      await api(projectApi + '/login', fields, { isCurrent: pending.canSubmit });
                      refresh();
                    }}
                  >
                    <Field
                      name="email"
                      type="email"
                      label={t('email')}
                      autocomplete="username webauthn"
                      onFocus={conditional.rearmOnFocus}
                    />
                    <PasswordField
                      name="password"
                      label={t('password')}
                      autoComplete="current-password"
                    />
                  </Form>
                </>
              )}

              {request.status === 'unavailable' && (
                <Callout tone="warning" role="status">
                  {t('yourAccountCannotGrantAllRequestedOperationsAskYourProject')}
                </Callout>
              )}

              <AccountDisclosure request={request} t={t} />

              {request.status === 'consent' && (
                <Form
                  key={request.review}
                  className="form-stack consent-actions"
                  disabled={blocked}
                  submit={t('allowConnection')}
                  extraActions={<button className="btn btn-ghost-danger" name="deny" value="yes" type="submit" disabled={blocked}>{t('denyConnection')}</button>}
                  action={fields => decide(!fields.deny, !fields.deny && fields.offline === 'on')}
                >
                  {request.offline && (
                    <label
                      className="check-row"
                      style={{
                        padding: '0.65rem 0.8rem',
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--border-subtle)',
                        background: 'var(--bg-surface-subtle)',
                      }}
                    >
                      <input name="offline" type="checkbox" />
                      <span>
                        {t('allowThisClientToUseTheListedPermissionsAfterI')}
                      </span>
                    </label>
                  )}
                </Form>
              )}

              {request.status !== 'consent' && (
                <Form variant="ghost-danger" disabled={blocked} submit={t('denyConnection')} action={() => decide(false)} />
              )}
            </>
          )}

          <div className="consent-secondary">
            {request?.review && !failed && (
              <Form variant="ghost" className="form-inline-action" disabled={blocked} submit={t('switchAccount')}
                action={() => act(async () => {
                  await api(projectApi + '/mcp/switch-account', {
                    transaction,
                    review: request.review,
                  }, { isCurrent: pending.canSubmit });
                  refresh();
                })} />
            )}
            <a href="/account">{t('backToYourAccount')}</a>
          </div>
        </section>
      </main>
    </>
  );
}
