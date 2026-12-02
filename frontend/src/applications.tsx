import { ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { useId, useState, type ReactNode } from 'react';
import { Callout, CopyValueField, Field, Form, Icon, SegmentedControl, StatusBadge } from './shared';
import type { SecretState } from './secret_rotation';

export type ClientType = 'confidential_web' | 'native_public';
export type ApplicationScope = { scope: string; description: string };
type ClientCredentials = Omit<SecretState, 'secret_revision'> & (
  | { client_type: 'confidential_web'; secret_revision: string }
  | { client_type: 'native_public'; secret_revision: null }
);
export type ResourceGrant = {
  resource_id: string;
  resource_name: string;
  resource_uri: string;
  scopes: string[];
  allow_offline: boolean;
};
export type ResourceClient = Pick<ResourceGrant, 'scopes' | 'allow_offline'> & {
  id: string;
  name: string;
  enabled: boolean;
  token_endpoint_auth_method: string;
};
export type ResourceSource = { scope: string; kind: 'member' | 'group'; subject: string };
export type ApplicationConnection = {
  kind: 'website' | 'resource';
  id: string;
  user_id: string;
  member: string;
  client: string;
  resource?: string;
  scopes: string[];
  offline_until?: string | null;
};
export type Application = ClientCredentials & {
  enabled: boolean;
  revision: string;
  oidc_enabled: boolean;
  launch_url: string | null;
  redirect_uris: string[];
  token_auth_method: string;
  allow_no_pkce: boolean;
  consent_mode: 'implicit' | 'explicit';
  resource_grants: ResourceGrant[];
  connections: ApplicationConnection[];
};
export type Resource = SecretState & {
  uri: string;
  enabled: boolean;
  launch_url: string | null;
  revision: string;
  scopes: ApplicationScope[];
  clients: ResourceClient[];
  sources: ResourceSource[];
  connections: ApplicationConnection[];
};
export type ApplicationWrite = (endpoint: string, body: unknown, method?: 'PATCH' | 'DELETE') => Promise<void>;
export type ApplicationRegister = (name: string, endpoint: '/applications' | '/resources', body: Record<string, unknown>) => Promise<void>;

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
  const errorId = useId();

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
                aria-describedby={issue ? errorId + index : undefined}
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
            {issue && <p className="field-help" role="status" id={errorId + index}>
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

function validRedirects(uris: string[], native: boolean, existing?: string[]) {
  return uris.length >= 1 && uris.length <= 32 && new Set(uris).size === uris.length
    && uris.every(uri => existing?.includes(uri) || !redirectIssue(uri, native));
}

type ApplicationKind = 'web' | 'native' | 'api';
const applicationKinds = [
  { value: 'web', label: 'webApplication', help: 'webApplicationHelp' },
  { value: 'native', label: 'nativeApplication', help: 'nativeApplicationHelp' },
  { value: 'api', label: 'apiClient', help: 'apiClientHelp' },
] as const;

type GrantOptions = Pick<ResourceGrant, 'scopes' | 'allow_offline'>;
const emptyGrant = { scopes: [], allow_offline: false };

export function ApplicationEditor({ application, resources, resourceId, createResource, close, reauth, save, register }: {
  application?: Application; resources: Resource[]; resourceId?: string;
  createResource: () => void; close: () => void; reauth: ReactNode;
  save: ApplicationWrite; register: ApplicationRegister;
}) {
  const { t } = useI18n();
  const descriptionId = useId();
  const [kind, setKind] = useState<ApplicationKind>(application
    ? !application.oidc_enabled ? 'api' : application.client_type === 'native_public' ? 'native' : 'web'
    : resourceId ? 'api' : 'web');
  const [redirects, setRedirects] = useState(application?.redirect_uris ?? ['']);
  const [apiClientType, setApiClientType] = useState<ClientType>(application?.client_type ?? 'confidential_web');
  const [consent, setConsent] = useState<'implicit' | 'explicit'>(application?.consent_mode ?? 'implicit');
  const [method, setMethod] = useState(application?.token_auth_method ?? 'client_secret_basic');
  const [allowNoPkce, setAllowNoPkce] = useState(application?.allow_no_pkce ?? false);
  const [grants, setGrants] = useState<Record<string, GrantOptions>>(() => {
    if (application) return Object.fromEntries(application.resource_grants.map(grant => [grant.resource_id, grant]));
    const initialResource = resourceId ?? (resources.length === 1 ? resources[0].id : undefined);
    return initialResource ? { [initialResource]: emptyGrant } : {};
  });
  const oidc = kind !== 'api';
  const native = kind === 'native' || (kind === 'api' && apiClientType === 'native_public');
  const needsResource = !oidc && !application && resources.length === 0;
  const resourceGrants = resources.flatMap(resource => {
    const options = grants[resource.id];
    if (!options) return [];
    return [{
      resource_id: resource.id, allow_offline: options.allow_offline,
      scopes: options.scopes.filter(scope => resource.scopes.some(definition => definition.scope === scope)),
    }];
  });
  const initialGrants = application?.resource_grants ?? [];
  const invalidGrants = resourceGrants.some(grant => !grant.scopes.length
    && !initialGrants.some(initial => initial.resource_id === grant.resource_id && !initial.scopes.length));
  const submittedGrants = oidc && !application ? [] : resourceGrants;
  const missingGrants = !oidc && !submittedGrants.length;
  const blockedGrants = ((application || !oidc) && invalidGrants) || (missingGrants && (!application || resources.length > 0));

  function selectResource(id: string, selected: boolean) {
    setGrants(current => {
      const next = { ...current };
      if (selected) next[id] = initialGrants.find(grant => grant.resource_id === id) ?? emptyGrant;
      else delete next[id];
      return next;
    });
  }

  return (
    <ModalDialog open wide onClose={close} title={application ? t('editApplication') : t('addApplication')}>
      <div className="form-stack">
        {reauth}
        <Form submit={application ? t('saveChanges') : t('addApplication')}
          disabled={!validRedirects(redirects, native, application?.redirect_uris)
            || blockedGrants}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
          action={async fields => {
            const body = {
              name: fields.name, redirect_uris: redirects, token_auth_method: native ? 'none' : method,
              resource_grants: submittedGrants,
              ...(oidc ? {
                launch_url: fields.launch_url || null, consent_mode: consent,
                allow_no_pkce: !native && method === 'client_secret_post' && allowNoPkce,
              } : {}),
            };
            if (application) await save('/applications/' + application.id, { ...body, revision: application.revision }, 'PATCH');
            else await register(fields.name.trim(), '/applications', {
              ...body, oidc_enabled: oidc, client_type: native ? 'native_public' : 'confidential_web',
            });
            close();
          }}>
          {!application && (
            <fieldset className="application-fields">
              <legend className="field-label">{t('applicationType')}</legend>
              <div className="choice-grid application-kind-grid">
                {applicationKinds.map(choice => (
                  <label key={choice.value} className={'choice-card' + (choice.value === kind ? ' is-selected' : '')}>
                    <input type="radio" name="application_type" aria-label={t(choice.label)} aria-describedby={descriptionId + choice.value} checked={choice.value === kind} onChange={() => setKind(choice.value)} />
                    <span className="choice-card-title">{t(choice.label)}</span>
                    <span className="choice-card-desc" id={descriptionId + choice.value}>{t(choice.help)}</span>
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          {needsResource ? (
            <Callout tone="warning">
              <p>{t('apiClientNeedsResource')}</p>
              <button type="button" className="btn btn-secondary" onClick={createResource}>{t('createResourceFirst')}</button>
            </Callout>
          ) : (
            <>
              <Field name="name" label={t('applicationName')} initial={application?.name} maxLength={100} />
              {!oidc && !application && <SegmentedControl label={t('credentialType')} value={apiClientType} onChange={setApiClientType}
                options={[
                  { value: 'confidential_web', label: t('confidentialCredential') },
                  { value: 'native_public', label: t('publicCredential') },
                ]} />}
              <RedirectEditor entries={redirects} onChange={setRedirects} native={native} existing={application?.redirect_uris} />
              {oidc && <>
                <Field name="launch_url" type="url" mono required={false} label={t('launchURLOptional')}
                  initial={application?.launch_url ?? ''} placeholder="https://app.example.org/"
                  help={t('leaveBlankToHideTheShortcutInTheMemberPortal')} />
                <SegmentedControl label={t('authorizationConsent')} value={consent} onChange={setConsent}
                  options={[
                    { value: 'implicit', label: t('skipConsentFirstParty') },
                    { value: 'explicit', label: t('askForConsent') },
                  ]} />
              </>}
              {!native && <details className="disclosure">
                <summary><span>{t('advancedSettings')}</span><Icon name="chevron-down" size={16} /></summary>
                <div className="disclosure-body">
                  <SegmentedControl label={t('tokenAuthentication')} value={method} onChange={setMethod}
                    options={[
                      { value: 'client_secret_basic', label: 'client_secret_basic' },
                      { value: 'client_secret_post', label: 'client_secret_post' },
                    ]} />
                  {oidc && method === 'client_secret_post' && (
                    <label className="check-row">
                      <input type="checkbox" checked={allowNoPkce} onChange={event => setAllowNoPkce(event.target.checked)} />
                      <span>{t('allowLegacyClientsToOmitPKCE')}</span>
                    </label>
                  )}
                </div>
              </details>}
              {(!oidc || application) && resources.length > 0 && (
                <fieldset className="application-fields">
                  <legend className="field-label">{t('apiResources')}</legend>
                  {resources.map(resource => {
                    const options = grants[resource.id];
                    return <div key={resource.id} className="surface-inset">
                      <label className="check-row">
                        <input type="checkbox" checked={Boolean(options)} onChange={event => selectResource(resource.id, event.target.checked)} />
                        <strong>{resource.name}</strong>
                      </label>
                      {options && <>
                        <fieldset className="application-fields">
                          <legend className="field-label">{t('scopes')}</legend>
                          {resource.scopes.map(scope => <label className="check-row" key={scope.scope}>
                            <input type="checkbox" checked={options.scopes.includes(scope.scope)} onChange={event => {
                              const selected = event.target.checked;
                              setGrants(current => {
                                const options = current[resource.id];
                                if (!options) return current;
                                const scopes = selected ? [...options.scopes, scope.scope] : options.scopes.filter(item => item !== scope.scope);
                                return { ...current, [resource.id]: { ...options, scopes } };
                              });
                            }} />
                            <span><code>{scope.scope}</code> · {scope.description}</span>
                          </label>)}
                        </fieldset>
                        <label className="check-row">
                          <input type="checkbox" checked={options.allow_offline} onChange={event => {
                            const allow_offline = event.target.checked;
                            setGrants(current => {
                              const options = current[resource.id];
                              return options ? { ...current, [resource.id]: { ...options, allow_offline } } : current;
                            });
                          }} />
                          <span>{t('allowThisClientToRequestOfflineAccess')}</span>
                        </label>
                      </>}
                    </div>;
                  })}
                  {blockedGrants && <p className="field-help" role="status">
                    {t(missingGrants ? 'selectAnApiResource' : 'selectScopesForEachApiResource')}
                  </p>}
                </fieldset>
              )}
            </>
          )}
        </Form>
      </div>
    </ModalDialog>
  );
}

export function ResourceEditor({ resource, close, reauth, save, register }: {
  resource?: Resource; close: () => void; reauth: ReactNode;
  save: ApplicationWrite; register: ApplicationRegister;
}) {
  const { t } = useI18n();
  const [scopes, setScopes] = useState(resource?.scopes ?? [{ scope: '', description: '' }]);
  return <ModalDialog open onClose={close} title={resource ? t('editApiResource') : t('addApiResource')}>
    <div className="form-stack">
      {reauth}
      <Form submit={resource ? t('saveChanges') : t('addApiResource')}
        extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
        action={async fields => {
          const body = { name: fields.name, scopes };
          if (resource) await save('/resources/' + resource.id, {
            ...body, revision: resource.revision, ...(resource.launch_url ? { launch_url: fields.launch_url || null } : {}),
          }, 'PATCH');
          else await register(fields.name.trim(), '/resources', { ...body, uri: fields.uri });
          close();
        }}>
        <Field name="name" label={t('resourceName')} initial={resource?.name} maxLength={100} />
        <Field name="uri" type="url" mono label={t('resourceURI')} initial={resource?.uri}
          readOnly={Boolean(resource)} placeholder="https://api.example.org/v1" />
        {resource?.launch_url && <Field name="launch_url" type="url" mono required={false}
          label={t('launchURLOptional')} initial={resource.launch_url}
          help={t('leaveBlankToHideTheShortcutInTheMemberPortal')} />}
        <ScopeEditor entries={scopes} onChange={setScopes} />
      </Form>
    </div>
  </ModalDialog>;
}

export function RemoveApplication({ name, resource, close, remove, reauth }: {
  name: string; resource?: boolean; close: () => void; remove: () => Promise<void>; reauth: ReactNode
}) {
  const { t } = useI18n();

  const label = resource ? t('deleteApiResource') : t('deleteApplication');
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

export function ApplicationHeader({ name, badge, enabled, launchUrl, actions, meta }: { name: string; badge: string; enabled: boolean; launchUrl?: string | null; actions?: ReactNode; meta?: ReactNode }) {
  const { t } = useI18n();

  return (
    <div className="card-header">
      <div className="card-header-copy">
        <div className="item-row-title">
          <h2>{name}</h2>
          <StatusBadge tone={enabled ? 'success' : 'neutral'}>
            {enabled ? t('enabled') : t('disabled')}
          </StatusBadge>
        </div>
        <div className="meta-inline"><span>{badge}</span>{meta}</div>
        {launchUrl
          ? <a className="card-description mono" target="_blank" rel="noreferrer" href={launchUrl}>{launchUrl}</a>
          : launchUrl === null && <p className="card-description">{t('launchURLNotSet')}</p>}
      </div>
      {actions}
    </div>
  );
}

export function ClientEndpoints({ id, redirectUris, issuer, resource, apiClient }: {
  id: string; redirectUris?: string[]; issuer?: string | null; resource?: boolean; apiClient?: boolean
}) {
  const { t } = useI18n();

  return (
    <div className="application-endpoints">
      <CopyValueField label={resource ? t('resourceID') : t('clientID')} value={id} />
      {issuer && (
        <>
          <CopyValueField label={t('issuerURL')} value={issuer} />
          <CopyValueField
            label={resource || apiClient ? t('oauthMetadataURL') : t('oidcDiscoveryURL')}
            value={issuer + (resource || apiClient ? '/.well-known/oauth-authorization-server' : '/.well-known/openid-configuration')} />
        </>
      )}
      {redirectUris?.length ? (
        <div className="field field-full copy-field">
          <span className="field-label">{t('redirectURIs')}</span>
          <ul className="application-uri-list mono">{redirectUris.map(uri => <li key={uri}>{uri}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}
