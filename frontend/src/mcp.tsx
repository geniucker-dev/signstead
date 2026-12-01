import { useI18n } from './i18n/context';
import { useState, type ReactNode } from 'react';
import {
  api,
  ApiError,
  Callout,
  Form,
  Field,
  Icon,

  CopyValueField,
  PasswordField,
  SelectField,
  StatusBadge,
  Topbar,

} from './shared';
import { hasPasskeySupport, PasskeyLogin } from './passkeys';
import { usePendingAuthorization } from './pending-authorization';
import type { ApplicationScope, ClientType } from './applications';

const projectApi = '/api/project';
type Consent = {
  status: 'login' | 'consent' | 'unavailable';
  client: string;
  resource: string;
  uri: string;
  callback: string;
  project: string;
  offline: boolean;
  email?: string;
  review?: string;
  scopes?: ApplicationScope[];
};

export function McpConsent() {
  const { formatError, t } = useI18n();
  const transaction = new URLSearchParams(location.search).get('transaction');
  const path = projectApi + '/mcp/consent';
  const pending = usePendingAuthorization<Consent>(
    path + '?transaction=' + encodeURIComponent(transaction ?? ''),
  );
  const { request, error, failed, checking, blocked, refresh } = pending;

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
      });
      location.assign(response.location);
    });
  }

  return (
    <>
      <Topbar projectName={request?.project || pending.project || undefined} />
      <main className="auth-stage">
        <section className="auth-card">
          <div className="auth-header">
            <span className="auth-context-chip">
              <Icon name="plug" size={14} />
              {t('mcpAuthorizationRequest')}
            </span>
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
              <div className="surface-inset">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span className="kv-label">{t('requestingClient')}</span>
                    <strong className="kv-value">{request.client}</strong>
                  </div>
                  <div className="kv-item">
                    <span className="kv-label">{t('targetResource')}</span>
                    <strong className="kv-value">{request.resource}</strong>
                    <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                      {request.uri}
                    </span>
                  </div>
                  <div className="kv-item">
                    <span className="kv-label">{t('callbackURL')}</span>
                    <span className="kv-value mono" style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                      {request.callback}
                    </span>
                  </div>
                  {request.email && (
                    <div className="kv-item">
                      <span className="kv-label">{t('signedInAccount')}</span>
                      <strong className="kv-value">{request.email}</strong>
                    </div>
                  )}
                </div>
              </div>

              {request.scopes && (
                <div>
                  <h2 style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>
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
                    base={projectApi}
                    disabled={blocked}
                    canSubmit={pending.canSubmit}
                    done={refresh}
                  />
                  {hasPasskeySupport() && (
                    <div className="or-divider">
                      <span>{t('orSignInWithPassword')}</span>
                    </div>
                  )}
                  <Form
                    fullWidth
                    disabled={blocked}
                    submit={t('signIn')}
                    action={async fields => {
                      if (!pending.canSubmit()) return;
                      await api(projectApi + '/login', fields);
                      refresh();
                    }}
                  >
                    <Field
                      name="email"
                      type="email"
                      label={t('email')}
                      autocomplete="username"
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

              {request.status === 'consent' && (
                <Form
                  key={request.review}
                  fullWidth
                  disabled={blocked}
                  submit={t('allowConnection')}
                  action={fields => decide(true, fields.offline === 'on')}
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

              <div className="btn-stack">
                {request.review && (
                  <Form
                    variant="secondary"
                    fullWidth
                    disabled={blocked}
                    submit={t('switchAccount')}
                    action={() =>
                      act(async () => {
                        await api(projectApi + '/mcp/switch-account', {
                          transaction,
                          review: request.review,
                        });
                        refresh();
                      })
                    }
                  />
                )}
                <Form
                  variant="danger-outline"
                  fullWidth
                  disabled={blocked}
                  submit={t('denyConnection')}
                  action={() => decide(false)}
                />
              </div>
            </>
          )}

          <div style={{ textAlign: 'center' }}>
            <a href="/account" style={{ fontSize: 'var(--text-sm)' }}>
              {t('backToYourAccount')}
            </a>
          </div>
        </section>
      </main>
    </>
  );
}

export type McpConnection = {
  kind: 'website' | 'resource';
  client_type?: ClientType;
  id: string;
  client: string;
  resource?: string;
  uri?: string;
  scopes: string[];
  offline_until?: string | null;
  offline_status?: 'pending' | 'active' | 'ended' | null;
};

export function McpConnections({

  connections,
  disabled,
  disconnect,
}: {

  connections: McpConnection[];
  disabled: boolean;
  disconnect: (connection: McpConnection) => Promise<void>;
}) {
  const { formatDateTime, formatRich, t } = useI18n();

  if (connections.length === 0) return null;

  return (
    <section className="card">
      <div className="card-header">
        <div className="card-header-copy">
          <h2>{t('authorizedConnections')}</h2>
          <p className="card-description">
            {t('reviewOrDisconnectApplicationsYouHaveAuthorized')}
          </p>
        </div>
      </div>
      <ul className="item-list">
        {connections.map(connection => (
          <li className="item-row" key={connection.kind + connection.id}>
            <div className="item-row-main">
              <div className="item-row-title">
                <span>{connection.client}</span>
                {connection.offline_status === 'pending' && (
                  <StatusBadge tone="warning">
                    {t('offlineAccessPending')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'active' && (
                  <StatusBadge tone="info">
                    {t('offlineAccessActive')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'ended' && (
                  <StatusBadge tone="neutral">
                    {t('offlineAccessEnded')}
                  </StatusBadge>
                )}
              </div>
              <div className="item-row-meta">
                {connection.kind === 'website' ? <span>{t(connection.client_type === 'native_public' ? 'nativeApplication' : 'webClientBadge')}</span> : (
                  <><span>{connection.resource}</span><code>{connection.uri}</code></>
                )}
                <span>·</span>
                <span>{connection.scopes.join(' · ')}</span>
              </div>
              {connection.offline_status === 'pending' && (
                <p className="field-help">
                  {t('offlineAccessApprovedWaitingForTheClientToRedeemThe')}
                </p>
              )}
              {connection.offline_status === 'active' && connection.offline_until && (
                <p className="field-help">
                  {formatRich('offlineAccessUntil', {
                    date: <time dateTime={connection.offline_until}>{formatDateTime(connection.offline_until)}</time>,
                  })}
                </p>
              )}
              {connection.offline_status === 'ended' && (
                <p className="field-help">{t('offlineAccessHasEnded')}</p>
              )}
            </div>
            <Form
              variant="danger-outline"
              size="sm"
              className="form-inline-action"
              disabled={disabled}
              submit={t('disconnect')}
              action={() => disconnect(connection)}
            />
          </li>
        ))}
      </ul>
    </section>
  );
}
