import { useI18n } from './i18n/context';
import { useState, type ReactNode } from 'react';
import { CopyValueField, Field, Form, Icon, ModalDialog, SegmentedControl, SelectField, StatusBadge } from './shared';
import type { SecretState } from './secret_rotation';

export type ClientType = 'confidential_web' | 'native_public';
export type ApplicationScope = { scope: string; description: string };
type ClientCredentials = Omit<SecretState, 'secret_revision'> & (
  | { client_type: 'confidential_web'; secret_revision: string }
  | { client_type: 'native_public'; secret_revision: null }
);
export type WebsiteClient = ClientCredentials & {
  redirect_uris: string[];
  token_auth_method: string;
  allow_no_pkce: boolean;
  consent_mode: 'implicit' | 'explicit';
};
export type Resource = SecretState & { uri: string; scopes: ApplicationScope[] };
export type ResourceClient = ClientCredentials & {
  enabled: boolean;
  allow_offline: boolean;
  token_endpoint_auth_method: string;
  redirect_uris: string[];
  scopes: string[];
};
export type ResourceSource = { scope: string; kind: 'member' | 'group'; subject: string };
export type ApplicationConnection = {
  id: string;
  user_id?: string;
  member: string;
  client: string;
  scopes: string[];
  offline_until?: string | null;
};
type ApplicationBase = { id: string; name: string; launch_url: string | null; enabled: boolean; revision: string; connections: ApplicationConnection[] };
export type ResourceApplication = ApplicationBase & {
  type: 'resource';
  resource: Resource;
  clients: ResourceClient[];
  sources: ResourceSource[];
};
export type Application = (ApplicationBase & { type: 'oidc'; oidc: WebsiteClient }) | ResourceApplication;
export type ApplicationWrite = (endpoint: string, body: unknown, method?: 'PATCH' | 'DELETE') => Promise<void>;
export type ApplicationRegister = (name: string, endpoint: `/applications${string}`, body: Record<string, unknown>) => Promise<void>;

type RedirectIssue = 'invalid' | 'duplicate' | 'localhost';
function redirectIssue(uri: string, native: boolean): RedirectIssue | undefined {
  if (!uri || /[#*\\\s\p{Cc}]/u.test(uri) || new TextEncoder().encode(uri).length > 2048) return 'invalid';
  try {
    const url = new URL(uri);
    if (native && url.protocol === 'http:' && url.hostname === 'localhost') return 'localhost';
    if (url.username || url.password || uri.split(/[/?]/, 4)[2]?.includes('@')) return 'invalid';
    if (!uri.startsWith('https://') && (!native || !/^http:\/\/(127\.0\.0\.1|\[::1\])(?::[0-9]+)?(?:[/?]|$)/.test(uri) || url.port === '0')) return 'invalid';
    for (const key of url.searchParams.keys()) {
      if (['code', 'state', 'iss', 'error', 'error_description', 'error_uri'].includes(key)) return 'invalid';
    }
  } catch {
    return 'invalid';
  }
}

function RedirectEditor({ entries, onChange, native, existing }: {
  entries: string[]; onChange: (uris: string[]) => void; native: boolean; existing?: string[];
}) {
  const { t } = useI18n();

  return (
    <fieldset className="application-fields">
      <legend className="field-label">{t('redirectURIs')}</legend>
      <p className="field-help">
        {native
          ? t('useHTTPSOrAnHTTPLoopbackIPAddress1270')
          : t('enterEachHTTPSRedirectURIExactlyAsTheClientSends')}
      </p>
      {entries.map((uri, index) => {
        const issue = uri && (entries.indexOf(uri) !== index ? 'duplicate' : existing?.includes(uri) ? undefined : redirectIssue(uri, native));
        return (
          <div key={index} className="form-stack">
            <div className="application-input-row">
              <input
                className="input mono"
                type="url"
                required
                spellCheck={false}
                aria-label={t('redirectURIPosition', { position: index + 1 })}
                aria-invalid={Boolean(issue)}
                value={uri}
                placeholder={native ? 'http://127.0.0.1/callback' : 'https://app.example.org/callback'}
                onChange={event => onChange(entries.map((value, row) => row === index ? event.target.value : value))}
                onPaste={event => {
                  const pasted = event.clipboardData.getData('text');
                  if (!/[\r\n]/.test(pasted)) return;
                  event.preventDefault();
                  const lines = pasted.split(/\r\n|\n|\r/).map(line => line.trim()).filter(Boolean);
                  if (lines.length) onChange([...entries.slice(0, index), ...lines, ...entries.slice(index + 1)]);
                }}
              />
              <button type="button" className="btn btn-secondary btn-icon" disabled={entries.length <= 1}
                aria-label={t('removeRedirectURIPosition', { position: index + 1 })}
                onClick={() => onChange(entries.filter((_, row) => row !== index))}>
                <Icon name="x" size={16} />
              </button>
            </div>
            {issue && <p className="field-help" role="status">
              {issue === 'duplicate'
                ? t('error.duplicate_redirect_uri')
                : issue === 'localhost'
                  ? t('error.loopback_ip_literal_required')
                  : t('error.invalid_redirect_uri')}
            </p>}
          </div>
        );
      })}
      {entries.length > 32 && <p className="field-help" role="status">{t('useUpTo32RedirectURIs')}</p>}
      <div>
        <button type="button" className="btn btn-secondary btn-sm" disabled={entries.length >= 32}
          onClick={() => onChange([...entries, ''])}>
          <Icon name="plus" size={15} /> {t('addRedirectURI')}
        </button>
      </div>
    </fieldset>
  );
}

function ScopeEditor({ entries, onChange }: {
  entries: ApplicationScope[]; onChange: (scopes: ApplicationScope[]) => void
}) {
  const { t } = useI18n();

  return (
    <fieldset className="application-fields application-scopes">
      <legend className="field-label">{t('scopes')}</legend>
      {entries.map((row, index) => (
        <div className="application-scope-row" key={index}>
          {(['scope', 'description'] as const).map(key => (
            <label className="field" key={key}>
              <span className="field-label">{key === 'scope' ? t('scope') : t('description')}</span>
              <input className={key === 'scope' ? 'input mono' : 'input'} value={row[key]} required
                maxLength={key === 'scope' ? 64 : 100}
                onChange={event => onChange(entries.map((value, rowIndex) => rowIndex === index ? { ...value, [key]: event.target.value } : value))} />
            </label>
          ))}
          <button type="button" className="btn btn-secondary btn-icon" disabled={entries.length <= 1}
            aria-label={t('removeScopePosition', { position: index + 1 })}
            onClick={() => onChange(entries.filter((_, rowIndex) => rowIndex !== index))}>
            <Icon name="x" size={16} />
          </button>
        </div>
      ))}
      <div>
        <button type="button" className="btn btn-secondary btn-sm" disabled={entries.length >= 24}
          onClick={() => onChange([...entries, { scope: '', description: '' }])}>
          <Icon name="plus" size={15} /> {t('addScope')}
        </button>
      </div>
    </fieldset>
  );
}

function ClientTypeField({ clientType, onChange, disabled }: {
  clientType: ClientType; onChange: (value: ClientType) => void; disabled: boolean
}) {
  const { t } = useI18n();

  return (
    <SelectField name="client_type" label={t('clientType')} value={clientType}
      onChange={value => onChange(value as ClientType)} disabled={disabled}>
      <option value="confidential_web">{t('confidentialWeb')}</option>
      <option value="native_public">{t('nativeCLIPublic')}</option>
    </SelectField>
  );
}

function validRedirects(uris: string[], native: boolean, existing?: string[]) {
  return uris.length >= 1 && uris.length <= 32 && new Set(uris).size === uris.length
    && uris.every(uri => existing?.includes(uri) || !redirectIssue(uri, native));
}

export function ApplicationEditor({ application, close, reauth, save, register }: {
  application?: Application; close: () => void; reauth: ReactNode;
  save: ApplicationWrite; register: ApplicationRegister
}) {
  const { t } = useI18n();

  const website = application?.type === 'oidc' ? application.oidc : undefined;
  const resource = application?.type === 'resource' ? application.resource : undefined;
  const [type, setType] = useState<Application['type']>(application?.type ?? 'oidc');
  const [redirects, setRedirects] = useState(website?.redirect_uris ?? ['']);
  const [scopes, setScopes] = useState(resource?.scopes ?? [{ scope: '', description: '' }]);
  const [clientType, setClientType] = useState<ClientType>(website?.client_type ?? 'confidential_web');
  const [consent, setConsent] = useState<'implicit' | 'explicit'>(website?.consent_mode ?? 'implicit');
  const [method, setMethod] = useState(website?.token_auth_method ?? 'client_secret_basic');
  const native = clientType === 'native_public';
  return (
    <ModalDialog open onClose={close} title={application ? t('editApplication') : t('addApplication')}>
      <div className="form-stack">
        {reauth}
        <Form submit={application ? t('saveChanges') : t('addApplication')}
          disabled={type === 'oidc' && !validRedirects(redirects, native, website?.redirect_uris)}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
          action={async fields => {
            const body = {
              name: fields.name, launch_url: fields.launch_url || null,
              ...(type === 'oidc'
                ? { redirect_uris: redirects, consent_mode: consent, token_auth_method: native ? 'none' : method, allow_no_pkce: !native && method === 'client_secret_post' && fields.allow_no_pkce === 'on' }
                : { scopes }),
            };
            if (application) await save('/applications/' + application.id, { ...body, revision: application.revision }, 'PATCH');
            else await register(fields.name.trim(), '/applications', {
              ...body, type, ...(type === 'oidc' ? { client_type: clientType } : { uri: fields.uri }),
            });
            close();
          }}>
          {!application && (
            <div className="choice-grid" role="radiogroup" aria-label={t('applicationType')}>
              {(['oidc', 'resource'] as const).map(choice => (
                <label key={choice} className={'choice-card' + (choice === type ? ' is-selected' : '')}>
                  <input type="radio" name="application_type" checked={choice === type} onChange={() => setType(choice)} />
                  <span className="choice-card-title">{choice === 'oidc' ? t('webApplicationOIDC') : t('apiMCPService')}</span>
                </label>
              ))}
            </div>
          )}
          <Field name="name" label={type === 'oidc' ? t('applicationName') : t('serviceName')}
            initial={application?.name} maxLength={100} />
          {type === 'resource' ? (
            <>
              <Field name="uri" type="url" mono label={t('resourceURI')} initial={resource?.uri}
                readOnly={Boolean(resource)} placeholder="https://api.example.org/v1" />
              <ScopeEditor entries={scopes} onChange={setScopes} />
            </>
          ) : <RedirectEditor entries={redirects} onChange={setRedirects} native={native} existing={website?.redirect_uris} />}
          <Field name="launch_url" type="url" mono required={false}
            label={t('launchURLOptional')}
            initial={application?.launch_url ?? ''} placeholder="https://app.example.org/"
            help={type === 'resource' ? t('resourceLaunchURLHelp') : t('leaveBlankToHideTheShortcutInTheMemberPortal')} />
          {type === 'oidc' && (
            <>
              <SegmentedControl label={t('authorizationConsent')} value={consent} onChange={setConsent}
                options={[
                  { value: 'implicit', label: t('skipConsentFirstParty') },
                  { value: 'explicit', label: t('askForConsent') },
                ]} />
              <details className="disclosure">
                <summary><span>{t('advancedOIDCSettings')}</span><Icon name="chevron-down" size={16} /></summary>
                <div className="disclosure-body">
                  <ClientTypeField clientType={clientType} onChange={setClientType} disabled={Boolean(application)} />
                  {!native && (
                    <>
                      <SegmentedControl label={t('tokenAuthentication')} value={method} onChange={setMethod}
                        options={[
                          { value: 'client_secret_basic', label: 'client_secret_basic' },
                          { value: 'client_secret_post', label: 'client_secret_post' },
                        ]} />
                      {method === 'client_secret_post' && (
                        <label className="check-row">
                          <input name="allow_no_pkce" type="checkbox" defaultChecked={website?.allow_no_pkce} />
                          <span>{t('allowLegacyClientsToOmitPKCE')}</span>
                        </label>
                      )}
                    </>
                  )}
                </div>
              </details>
            </>
          )}
        </Form>
      </div>
    </ModalDialog>
  );
}

export function RemoveApplication({ name, client, close, remove, reauth }: {
  name: string; client?: boolean; close: () => void; remove: () => Promise<void>; reauth: ReactNode
}) {
  const { t } = useI18n();

  const label = client ? t('deleteClient') : t('deleteApplication');
  return (
    <ModalDialog open onClose={close} title={label} description={name}>
      <div className="form-stack">
        {reauth}
        <Form submit={label} variant="danger" action={async () => { await remove(); close(); }}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}>
          <label className="check-row">
            <input required type="checkbox" />
            <span>{t('permanentlyDeleteThisConfigurationAndRevokeItsActiveConnections')}</span>
          </label>
        </Form>
      </div>
    </ModalDialog>
  );
}

export function ApplicationHeader({ application, actions }: { application: Application; actions?: ReactNode }) {
  const { t } = useI18n();

  return (
    <div className="card-header">
      <div className="card-header-copy">
        <div className="item-row-title">
          <h2>{application.name}</h2>
          <StatusBadge tone="info" dot={false}>{application.type === 'oidc' ? t('webOIDC') : t('apiMCP')}</StatusBadge>
          <StatusBadge tone={application.enabled ? 'success' : 'neutral'}>
            {application.enabled ? t('enabled') : t('disabled')}
          </StatusBadge>
        </div>
        {application.launch_url
          ? <a className="card-description mono" target="_blank" rel="noreferrer" href={application.launch_url}>{application.launch_url}</a>
          : <p className="card-description">{t('launchURLNotSet')}</p>}
      </div>
      {actions}
    </div>
  );
}

export function ClientEndpoints({ id, redirectUris, issuer, resource }: {
  id: string; redirectUris?: string[]; issuer?: string | null; resource?: boolean
}) {
  const { t } = useI18n();

  return (
    <div className="application-endpoints">
      <CopyValueField label={resource ? t('resourceID') : t('clientID')} value={id} />
      {issuer && (
        <>
          <CopyValueField label={t('issuerURL')} value={issuer} />
          <CopyValueField
            label={resource ? t('oauthMetadataURL') : t('oidcDiscoveryURL')}
            value={issuer + (resource ? '/.well-known/oauth-authorization-server' : '/.well-known/openid-configuration')} />
        </>
      )}
      {redirectUris?.length ? (
        <div className="field field-full">
          <span className="field-label">{t('redirectURIs')}</span>
          <ul className="application-uri-list mono">{redirectUris.map(uri => <li key={uri}>{uri}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}

export function ResourceClientEditor({ application, client, close, reauth, save, register }: {
  application: ResourceApplication; client?: ResourceClient; close: () => void; reauth: ReactNode;
  save: ApplicationWrite; register: ApplicationRegister
}) {
  const { t } = useI18n();

  const [redirects, setRedirects] = useState(client?.redirect_uris ?? ['']);
  const [clientType, setClientType] = useState<ClientType>(client?.client_type ?? 'confidential_web');
  const native = clientType === 'native_public';
  const endpoint = `/applications/${application.id}/resource/clients` as const;
  return (
    <ModalDialog open onClose={close} title={client ? t('editClient') : t('addClient')}>
      <div className="form-stack">
        {reauth}
        <Form disabled={!validRedirects(redirects, native, client?.redirect_uris)} submit={client ? t('saveChanges') : t('addClient')}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
          action={async fields => {
            const body = {
              revision: application.revision,
              name: fields.name, redirect_uris: redirects, allow_offline: fields.allow_offline === 'on',
              scopes: application.resource.scopes.filter(scope => fields['scope-' + scope.scope]).map(scope => scope.scope),
            };
            if (client) await save(endpoint + '/' + client.id, body, 'PATCH');
            else await register(fields.name.trim(), endpoint, { ...body, client_type: clientType });
            close();
          }}>
          <Field name="name" label={t('clientName')} initial={client?.name} maxLength={100} />
          <ClientTypeField clientType={clientType} onChange={setClientType} disabled={Boolean(client)} />
          <RedirectEditor entries={redirects} onChange={setRedirects} native={native} existing={client?.redirect_uris} />
          <fieldset className="application-fields">
            <legend className="field-label">{t('scopes')}</legend>
            {application.resource.scopes.map(scope => (
              <label className="check-row" key={scope.scope}>
                <input name={'scope-' + scope.scope} type="checkbox" defaultChecked={client?.scopes.includes(scope.scope)} />
                <span><code>{scope.scope}</code> · {scope.description}</span>
              </label>
            ))}
          </fieldset>
          <label className="check-row">
            <input name="allow_offline" type="checkbox" defaultChecked={client?.allow_offline} />
            <span>{t('allowThisClientToRequestOfflineAccess')}</span>
          </label>
        </Form>
      </div>
    </ModalDialog>
  );
}
