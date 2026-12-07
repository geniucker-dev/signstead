import { ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Callout, CopyValueField, Field, Form, Icon, SegmentedControl, StatusBadge } from './shared';
import type { SecretState } from './secret_rotation';

export type ClientType = 'confidential_web' | 'native_public';
type AccessTokenFormat = 'opaque' | 'jwt';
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
  secret_revision: string | null;
  secret_retrievable: boolean;
  previous_secret_expires_at: string | null;
  dynamic?: boolean;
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
  dynamic?: boolean;
  launch_url: string | null;
  redirect_uris: string[];
  token_auth_method: string;
  allow_no_pkce: boolean;
  consent_mode: 'implicit' | 'explicit';
  resource_grants: ResourceGrant[];
  connections: ApplicationConnection[];
};
export type ResourcePersonalToken = {
  id: string;
  name: string;
  user_id: string;
  email: string;
  scopes: string[];
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
};

export type Resource = Omit<SecretState, 'secret_revision'> & (
  | { access_token_format: 'opaque'; secret_revision: string }
  | { access_token_format: 'jwt'; secret_revision: null }
) & {
  jwt_include_email: boolean;
  allow_personal_tokens: boolean;
  personal_tokens: ResourcePersonalToken[];
  allow_dynamic_registration: boolean;
  allow_dynamic_offline: boolean;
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
export type ApplicationRegister = (endpoint: '/applications' | '/resources', body: Record<string, unknown>) => Promise<void>;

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

type ScopeIssue = 'invalid' | 'reserved' | 'duplicate';
const RESERVED_SCOPES = new Set(['openid', 'profile', 'email', 'offline_access']);

export function scopeIssue(scope: string, entries: readonly ApplicationScope[], index: number): ScopeIssue | undefined {
  if (!scope) return;
  if (RESERVED_SCOPES.has(scope)) return 'reserved';
  if (scope.length > 64 || /[^A-Za-z0-9.:_-]/.test(scope)) return 'invalid';
  if (entries.findIndex(row => row.scope === scope) !== index) return 'duplicate';
}

export function validScopes(entries: readonly ApplicationScope[]) {
  return entries.length >= 1 && entries.length <= 24 && entries.every((row, index) => {
    const description = row.description.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');
    return Boolean(row.scope) && !scopeIssue(row.scope, entries, index) &&
      description.length > 0 && [...description].length <= 100 && !/\p{Cc}/u.test(description);
  });
}

export function ScopeEditor({ entries, onChange }: {
  entries: ApplicationScope[]; onChange: (scopes: ApplicationScope[]) => void
}) {
  const { t } = useI18n();
  const errorId = useId();

  return (
    <fieldset className="application-fields application-scopes">
      <legend className="field-label">{t('scopes')}</legend>
      {entries.map((row, index) => {
        const issue = scopeIssue(row.scope, entries, index);
        const issueId = errorId + index;
        return <div className="application-scope-row" key={index}>
          {(['scope', 'description'] as const).map(key => (
            <label className="field" key={key}>
              <span className="field-label">{key === 'scope' ? t('scope') : t('description')}</span>
              <input className={key === 'scope' ? 'input mono' : 'input'} value={row[key]} required
                maxLength={key === 'scope' ? 64 : undefined}
                placeholder={key === 'scope' ? t('scopePlaceholder') : t('scopeDescriptionPlaceholder')}
                spellCheck={key === 'scope' ? false : undefined}
                aria-invalid={key === 'scope' && issue ? true : undefined}
                aria-describedby={key === 'scope' && issue ? issueId : undefined}
                onChange={event => onChange(entries.map((value, rowIndex) => rowIndex === index ? { ...value, [key]: event.target.value } : value))} />
            </label>
          ))}
          <button type="button" className="btn btn-secondary btn-icon" disabled={entries.length <= 1}
            aria-label={t('removeScopePosition', { position: index + 1 })}
            onClick={() => onChange(entries.filter((_, rowIndex) => rowIndex !== index))}>
            <Icon name="x" size={16} />
          </button>
          {issue && <p className="field-help" role="status" id={issueId} style={{ gridColumn: '1 / -1' }}>
            {t(issue === 'reserved' ? 'scopeReservedError' : issue === 'duplicate' ? 'scopeDuplicateError' : 'scopeInvalidError')}
          </p>}
        </div>;
      })}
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

export function ApplicationEditor({ application, resources, resourceId, createResource, close, save, register }: {
  application?: Application; resources: Resource[]; resourceId?: string;
  createResource: () => void; close: () => void;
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
    const initialResource = resourceId ?? (kind === 'api' && resources.length === 1 ? resources[0].id : undefined);
    return initialResource ? { [initialResource]: emptyGrant } : {};
  });
  const [apiAccessOpen, setApiAccessOpen] = useState(false);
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
  const missingGrants = !oidc && !resourceGrants.length;
  const blockedGrants = invalidGrants || (missingGrants && (!application || resources.length > 0));

  function selectResource(id: string, selected: boolean) {
    setGrants(current => {
      const next = { ...current };
      if (selected) next[id] = initialGrants.find(grant => grant.resource_id === id) ?? emptyGrant;
      else delete next[id];
      return next;
    });
  }

  const resourceFields = (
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
  );

  return (
    <ModalDialog open wide onClose={close} title={application ? t('editApplication') : t('addApplication')}>
      <div className="form-stack">
        <Form submit={application ? t('saveChanges') : t('addApplication')}
          disabled={!validRedirects(redirects, native, application?.redirect_uris)
            || blockedGrants}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
          action={async fields => {
            const body = {
              name: fields.name, redirect_uris: redirects, token_auth_method: native ? 'none' : method,
              resource_grants: resourceGrants,
              ...(oidc ? {
                launch_url: fields.launch_url || null, consent_mode: consent,
                allow_no_pkce: !native && method === 'client_secret_post' && allowNoPkce,
              } : {}),
            };
            if (application) await save('/applications/' + application.id, { ...body, revision: application.revision }, 'PATCH');
            else await register('/applications', {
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
                    <input type="radio" name="application_type" aria-label={t(choice.label)} aria-describedby={descriptionId + choice.value} checked={choice.value === kind} onChange={() => {
                      setGrants(current => {
                        if (choice.value === 'api' && resources.length === 1 && !Object.keys(current).length) {
                          return { [resources[0].id]: emptyGrant };
                        }
                        if (kind === 'api' && choice.value !== 'api') {
                          return Object.fromEntries(Object.entries(current).filter(([, grant]) => grant.scopes.length));
                        }
                        return current;
                      });
                      setKind(choice.value);
                    }} />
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
              {resources.length > 0 && (oidc ? (
                <details className="disclosure" open={apiAccessOpen} onToggle={event => setApiAccessOpen(event.currentTarget.open)}>
                  <summary>
                    <span className="disclosure-summary-label">
                      {t('optionalApiResourceAccess')}
                      {resourceGrants.length > 0 && <span className="tab-count">{resourceGrants.length}</span>}
                    </span>
                    <Icon name="chevron-down" size={16} />
                  </summary>
                  <div className="disclosure-body">{resourceFields}</div>
                </details>
              ) : resourceFields)}
            </>
          )}
        </Form>
      </div>
    </ModalDialog>
  );
}

const resourceFormats = {
  opaque: { label: 'opaqueTokenOption', help: 'opaqueTokenOptionHelp', summary: 'opaqueTokenSummary' },
  jwt: { label: 'jwtTokenOption', help: 'jwtTokenOptionHelp', summary: 'jwtTokenSummary' },
} as const;

export function ResourceEditor({ resource, close, save, register }: {
  resource?: Resource; close: () => void;
  save: ApplicationWrite; register: ApplicationRegister;
}) {
  const { t } = useI18n();
  const [scopes, setScopes] = useState(resource?.scopes ?? [{ scope: '', description: '' }]);
  const [format, setFormat] = useState<AccessTokenFormat>(resource?.access_token_format ?? 'opaque');
  const [jwtIncludeEmail, setJwtIncludeEmail] = useState(resource?.jwt_include_email ?? false);
  const [dynamicRegistration, setDynamicRegistration] = useState(resource?.allow_dynamic_registration ?? false);
  const [dynamicOffline, setDynamicOffline] = useState(resource?.allow_dynamic_offline ?? false);
  const [allowPersonalTokens, setAllowPersonalTokens] = useState(resource?.allow_personal_tokens ?? false);
  const personalTokensHelp = useId();
  const formatHelp = useId();
  const emailHelp = useId();
  const registrationHelp = useId();
  const offlineHelp = useId();
  return <ModalDialog open wide onClose={close} title={resource ? t('editApiResource') : t('addApiResource')}>
    <div className="form-stack">
      <Form submit={resource ? t('saveChanges') : t('addApiResource')} disabled={!validScopes(scopes)}
        extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}
        action={async fields => {
          const body = {
            name: fields.name,
            jwt_include_email: format === 'jwt' && jwtIncludeEmail,
            allow_personal_tokens: allowPersonalTokens,
            allow_dynamic_registration: dynamicRegistration,
            allow_dynamic_offline: dynamicRegistration && dynamicOffline,
          };
          if (resource) await save('/resources/' + resource.id, {
            ...body, revision: resource.revision,
            ...(scopes !== resource.scopes ? { scopes } : {}),
            ...(resource.launch_url ? { launch_url: fields.launch_url || null } : {}),
          }, 'PATCH');
          else await register('/resources', { ...body, scopes, uri: fields.uri, access_token_format: format });
          close();
        }}>
        <Field name="name" label={t('resourceName')} initial={resource?.name} maxLength={100} />
        <Field name="uri" type="url" mono label={t('resourceURI')} initial={resource?.uri}
          readOnly={Boolean(resource)} placeholder="https://api.example.org/v1" />
        {resource?.launch_url && <Field name="launch_url" type="url" mono required={false}
          label={t('launchURLOptional')} initial={resource.launch_url}
          help={t('leaveBlankToHideTheShortcutInTheMemberPortal')} />}
        <div className="surface-inset">
          <fieldset className="application-fields">
            <legend className="field-label">{t('accessTokens')}</legend>
            {resource ? (
              <div className="field">
                <p className="field-label">{t(resourceFormats[format].summary)}</p>
                <p className="field-help">{t(resourceFormats[format].help)}</p>
              </div>
            ) : (
              <div className="choice-grid resource-format-grid" role="radiogroup" aria-label={t('accessTokenFormat')}>
                {(['opaque', 'jwt'] as const).map(value => (
                  <label key={value} className={'choice-card' + (value === format ? ' is-selected' : '')}>
                    <input type="radio" name="access_token_format" value={value} aria-label={t(resourceFormats[value].label)}
                      aria-describedby={formatHelp + value} checked={value === format} onChange={() => setFormat(value)} />
                    <span className="choice-card-title">{t(resourceFormats[value].label)}</span>
                    <span className="choice-card-desc" id={formatHelp + value}>{t(resourceFormats[value].help)}</span>
                  </label>
                ))}
              </div>
            )}
            {format === 'jwt' && <div className="field">
              <label className="check-row">
                <input type="checkbox" checked={jwtIncludeEmail} onChange={event => setJwtIncludeEmail(event.target.checked)} aria-describedby={emailHelp} />
                <span>{t('includeMemberEmailInJwt')}</span>
              </label>
              <p className="field-help" id={emailHelp}>{t('includeMemberEmailInJwtHelp')}</p>
            </div>}
            {resource && !resource.jwt_include_email && jwtIncludeEmail &&
              <Callout tone="warning" role="status">{t('includeMemberEmailDisconnectWarning')}</Callout>}
          </fieldset>
        </div>
        <div className="surface-inset">
          <fieldset className="application-fields">
            <legend className="field-label">{t('dynamicClientRegistration')}</legend>
            <div className="field">
              <label className="check-row">
                <input type="checkbox" checked={dynamicRegistration} onChange={event => {
                  const checked = event.target.checked;
                  setDynamicRegistration(checked);
                  if (!checked) setDynamicOffline(false);
                }} aria-describedby={registrationHelp} />
                <span>{t('allowDynamicClientRegistration')}</span>
              </label>
              <p className="field-help" id={registrationHelp}>{t('allowDynamicClientRegistrationHelp')}</p>
            </div>
            {dynamicRegistration && <div className="row-action-panel">
              <div className="field">
                <label className="check-row">
                  <input type="checkbox" checked={dynamicOffline} onChange={event => setDynamicOffline(event.target.checked)} aria-describedby={offlineHelp} />
                  <span>{t('allowDynamicOffline')}</span>
                </label>
                <p className="field-help" id={offlineHelp}>{t('allowDynamicOfflineHelp')}</p>
              </div>
            </div>}
            {Boolean(resource?.allow_dynamic_offline) && (!dynamicRegistration || !dynamicOffline) &&
              <Callout tone="warning" role="status">{t('dynamicOfflineRevocationWarning')}</Callout>}
          </fieldset>
        </div>
        <div className="surface-inset">
          <fieldset className="application-fields">
            <legend className="field-label">{t('personalAccessTokens')}</legend>
            <div className="field">
              <label className="check-row">
                <input type="checkbox" checked={allowPersonalTokens} aria-describedby={personalTokensHelp}
                  onChange={event => setAllowPersonalTokens(event.target.checked)} />
                <span>{t('allowPersonalAccessTokens')}</span>
              </label>
              <p className="field-help" id={personalTokensHelp}>
                {t(format === 'jwt' ? 'allowPersonalAccessTokensJwtHelp' : 'allowPersonalAccessTokensOpaqueHelp')}
              </p>
            </div>
            {Boolean(resource?.allow_personal_tokens) && !allowPersonalTokens &&
              <Callout tone="warning" role="status">
                {t(format === 'jwt' ? 'personalTokensDisableJwtWarning' : 'personalTokensDisableOpaqueWarning')}
              </Callout>}
          </fieldset>
        </div>
        <div className="surface-inset">
          <ScopeEditor entries={scopes} onChange={setScopes} />
        </div>
      </Form>
    </div>
  </ModalDialog>;
}

export function RemoveApplication({ name, resource, connector, close, remove }: {
  name: string; resource?: boolean; connector?: boolean; close: () => void; remove: () => Promise<void>
}) {
  const { t } = useI18n();

  const label = t(resource ? 'deleteApiResource' : connector ? 'deleteConnector' : 'deleteApplication');
  return (
    <ModalDialog open onClose={close} title={label} description={name}>
      <div className="form-stack">
        <Form submit={label} variant="danger" action={async () => { await remove(); close(); }}
          extraActions={<button type="button" className="btn btn-secondary" onClick={close}>{t('cancel')}</button>}>
          <label className="check-row">
            <input required type="checkbox" />
            <span>{t(connector ? 'deleteConnectorConfirm' : resource ? 'deleteResourceConfirm' : 'permanentlyDeleteThisConfigurationAndRevokeItsActiveConnections')}</span>
          </label>
        </Form>
      </div>
    </ModalDialog>
  );
}

function QuickCopyButton({ value, label }: { value: string; label: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const generation = useRef(0);
  useEffect(() => () => {
    generation.current++;
    clearTimeout(timer.current);
  }, [value]);
  return <button type="button" className="btn btn-ghost btn-sm card-copy-btn" onClick={async event => {
    event.stopPropagation();
    const request = ++generation.current;
    try {
      await navigator.clipboard.writeText(value);
      if (request !== generation.current) return;
      clearTimeout(timer.current);
      setCopied(true);
      timer.current = setTimeout(() => setCopied(false), 2000);
    } catch {
      // The field remains available in the expanded card.
    }
  }}>
    <Icon name={copied ? 'check' : 'copy'} size={15} /> {copied ? t('copied') : label}
  </button>;
}

export function ApplicationHeader({ name, enabled, cardId, expanded, onToggle, copyValue, copyLabel, actions, meta }: {
  name: string; enabled: boolean; cardId: string; expanded: boolean; onToggle: () => void;
  copyValue: string; copyLabel: string; actions?: ReactNode; meta: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="card-header card-header-collapsible">
      <div className="card-header-copy">
        <div className="item-row-title">
          <h2 className="card-collapse-heading">
            <button type="button" className="card-collapse-trigger" id={cardId + '-trigger'}
              aria-expanded={expanded} aria-controls={cardId + '-body'} onClick={onToggle}>
              <Icon name="chevron-down" size={16} /> {name}
            </button>
          </h2>
          <StatusBadge tone={enabled ? 'success' : 'neutral'}>
            {enabled ? t('enabled') : t('disabled')}
          </StatusBadge>
        </div>
        <div className="meta-inline card-collapse-meta">{meta}</div>
      </div>
      <div className="card-header-actions btn-group" onClick={event => event.stopPropagation()}>
        <QuickCopyButton key={copyValue} value={copyValue} label={copyLabel} />
        {actions}
      </div>
    </div>
  );
}

export function CardSection({ title, caption, children }: {
  title: string; caption?: string; children: ReactNode;
}) {
  return <div className="card-section">
    <div className="card-section-header">
      <h3>{title}</h3>
      {caption && <p className="section-caption">{caption}</p>}
    </div>
    {children}
  </div>;
}

export function ClientEndpoints({ id, redirectUris, issuer, apiClient, secretSlot }: {
  id: string; redirectUris?: string[]; issuer?: string | null; apiClient?: boolean; secretSlot?: ReactNode
}) {
  const { t } = useI18n();

  return (
    <div className="application-endpoints">
      <CopyValueField label={t('clientID')} value={id} />
      {secretSlot}
      {redirectUris?.length ? (
        <div className="field field-full copy-field">
          <span className="field-label">{t('redirectURIs')}</span>
          <ul className="application-uri-list mono">{redirectUris.map(uri => <li key={uri}>{uri}</li>)}</ul>
        </div>
      ) : null}
      {issuer && (
        <details className="disclosure">
          <summary><span>{t('protocolDiscovery')}</span><Icon name="chevron-down" size={16} /></summary>
          <div className="disclosure-body">
            <CopyValueField label={t('issuerURL')} value={issuer} />
            <CopyValueField label={apiClient ? t('oauthMetadataURL') : t('oidcDiscoveryURL')}
              value={issuer + (apiClient ? '/.well-known/oauth-authorization-server' : '/.well-known/openid-configuration')} />
          </div>
        </details>
      )}
    </div>
  );
}
