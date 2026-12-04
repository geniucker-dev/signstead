import { useId, useLayoutEffect, useMemo, useReducer, useRef, useState, type RefObject } from 'react';
import { retainCards, toggleCard } from './card_navigation';
import { Delivery, ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { Callout, CopyValueField, Field, Form, Icon, SegmentedControl, SelectField } from './shared';

type TokenFormat = 'opaque' | 'jwt';

export type PersonalTokenResource = {
  id: string;
  name: string;
  uri: string;
  access_token_format: TokenFormat;
  jwt_include_email: boolean;
  scopes: { name: string; description: string }[];
};

export type MemberPersonalToken = {
  id: string;
  name: string;
  resource_id: string;
  resource_name: string;
  resource_uri: string;
  access_token_format: TokenFormat;
  scopes: string[];
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
};

export type IssuedPersonalToken = Pick<MemberPersonalToken, 'name' | 'resource_uri'
  | 'access_token_format' | 'expires_at'> & { token: string };

export type PersonalTokenRequest = {
  resource_id: string;
  name: string;
  scopes: string[];
  expires_in_days: 7 | 30 | 90;
  jwt_include_email: boolean;
};

type CreateToken = (request: PersonalTokenRequest, isStillOpen: () => boolean) => Promise<IssuedPersonalToken>;

type TokenDelivery = IssuedPersonalToken & { resource_name: string };
type TokenDialog = { kind: 'creating'; openId: number; resourceId: string } | { kind: 'issued'; issued: TokenDelivery } | null;
type TokenDialogAction = { type: 'open'; openId: number; resourceId: string } | { type: 'issued'; openId: number; issued: TokenDelivery } | { type: 'close' };

export function updateTokenDialog(state: TokenDialog, action: TokenDialogAction): TokenDialog {
  switch (action.type) {
    case 'open': return { kind: 'creating', openId: action.openId, resourceId: action.resourceId };
    case 'issued': return state?.kind === 'creating' && state.openId === action.openId
      ? { kind: 'issued', issued: action.issued } : state;
    case 'close': return null;
  }
}

function FormatBadge({ format }: { format: TokenFormat }) {
  const { t } = useI18n();
  return <span className="tag">{t(format === 'jwt' ? 'jwtTokenBadge' : 'opaqueTokenBadge')}</span>;
}

export const MAX_PERSONAL_TOKENS_PER_RESOURCE = 5;

export type PersonalTokenResourceGroup = Pick<PersonalTokenResource, 'id' | 'name' | 'uri' | 'access_token_format'> & {
  resource?: PersonalTokenResource;
  tokens: MemberPersonalToken[];
};

export function groupPersonalTokensByResource(resources: PersonalTokenResource[], tokens: MemberPersonalToken[]): PersonalTokenResourceGroup[] {
  const groups = new Map<string, PersonalTokenResourceGroup>(resources.map(resource => [resource.id, {
    id: resource.id, name: resource.name, uri: resource.uri,
    access_token_format: resource.access_token_format, resource, tokens: [],
  }]));
  const orphans = new Map<string, PersonalTokenResourceGroup>();
  for (const token of tokens) {
    const group = groups.get(token.resource_id) ?? orphans.get(token.resource_id);
    if (group) group.tokens.push(token);
    else orphans.set(token.resource_id, {
      id: token.resource_id, name: token.resource_name, uri: token.resource_uri,
      access_token_format: token.access_token_format, tokens: [token],
    });
  }
  return [...groups.values(), ...Array.from(orphans.values()).sort((a, b) => a.name.localeCompare(b.name))];
}

export function compactResourceUri(uri: string) {
  return uri.replace(/^[a-z][a-z\d+.-]*:\/\//i, '').replace(/^([^/?#]+)\/$/, '$1');
}

function PersonalTokenResourceRow({ group, expanded, toggle, open, revokeToken }: {
  group: PersonalTokenResourceGroup;
  expanded: boolean;
  toggle: () => void;
  open: (resourceId: string) => void;
  revokeToken: (id: string) => Promise<void>;
}) {
  const { t, formatDateTime, formatRich } = useI18n();
  const panelId = useId();
  const count = group.tokens.length;
  const limit = MAX_PERSONAL_TOKENS_PER_RESOURCE;
  const atLimit = count >= limit;
  const quotaText = t(atLimit ? 'personalTokenResourceQuotaFull'
    : count ? 'personalTokenResourceQuotaActive' : 'personalTokenResourceQuotaEmpty', { count, limit });
  const limitHint = atLimit ? t('personalTokenResourceLimitReachedHint', { limit }) : undefined;
  const resource = group.resource;

  function time(date: string) {
    return <time dateTime={date}>{formatDateTime(date)}</time>;
  }

  return <section id={'pat-resource-' + group.id} aria-label={group.name}
    className={'pat-resource-group' + (expanded ? ' is-expanded' : '')}>
    <div className="pat-resource-header card-header-collapsible">
      <div className="pat-resource-summary-col">
        <div className="item-row-title">
          <h3 className="card-collapse-heading">
            <button type="button" className="card-collapse-trigger pat-resource-trigger"
              aria-expanded={expanded} aria-controls={panelId} onClick={toggle}>
              <Icon name="chevron-right" size={16} /><span>{group.name}</span>
            </button>
          </h3>
          <FormatBadge format={group.access_token_format} />
        </div>
        <div className="meta-inline card-collapse-meta pat-resource-meta">
          <span className={atLimit ? 'meta-warning' : undefined}>{quotaText}</span>
          <code className="pat-resource-uri-compact" title={group.uri}>{compactResourceUri(group.uri)}</code>
        </div>
      </div>
      {resource && <div className="card-header-actions pat-resource-actions" onClick={event => event.stopPropagation()}>
        <button type="button" className="btn btn-secondary btn-sm" disabled={atLimit} title={limitHint}
          onClick={() => open(resource.id)}>
          <Icon name="plus" size={15} />{t('createTokenForResource')}
        </button>
      </div>}
    </div>
    <div id={panelId} className="pat-resource-body" hidden={!expanded}>
      <CopyValueField label={t('resourceURI')} value={group.uri} />
      {count === 0 ? <p className="field-help pat-resource-empty">{t('noPersonalTokensForResource')}</p>
        : <ul className="item-list pat-token-list">
          {group.tokens.map(token => <li key={token.id} className="item-row item-row-compact pat-token-row">
            <div className="item-row-main">
              <div className="item-row-title">{token.name}</div>
              <div className="tag-list">{token.scopes.map(scope => <code key={scope}>{scope}</code>)}</div>
              <div className="item-row-meta">
                <span>{formatRich('personalTokenCreatedAt', { date: time(token.created_at) })}</span>
                <span aria-hidden="true">·</span>
                <span>{formatRich('personalTokenExpiresAt', { date: time(token.expires_at) })}</span>
                {(token.access_token_format === 'opaque' || token.last_used_at) && <>
                  <span aria-hidden="true">·</span>
                  <span>{token.last_used_at ? formatRich('personalTokenLastUsedAt', { date: time(token.last_used_at) })
                    : t('personalTokenNeverUsed')}</span>
                </>}
              </div>
            </div>
            <Form variant="ghost-danger" size="sm" className="form-inline-action"
              submit={t('revoke')} action={() => revokeToken(token.id)} />
          </li>)}
        </ul>}
      {limitHint && <p className="field-help">{limitHint}</p>}
    </div>
  </section>;
}

export function PersonalTokensSection({
  resources, tokens, email, createToken, revokeToken, initialCreateResourceId, createLinkHandled,
}: {
  resources: PersonalTokenResource[];
  tokens: MemberPersonalToken[];
  email: string;
  createToken: CreateToken;
  revokeToken: (id: string) => Promise<void>;
  initialCreateResourceId?: string;
  createLinkHandled: RefObject<boolean>;
}) {
  const { t } = useI18n();
  const headingId = useId();
  const groups = useMemo(() => groupPersonalTokensByResource(resources, tokens), [resources, tokens]);
  const [expandedIds, setExpandedIds] = useState(() => new Set<string>());
  const [dialog, dispatch] = useReducer(updateTokenDialog, null);
  const mounted = useRef(false);
  const generation = useRef(0);
  const currentOpenId = useRef<number | undefined>(undefined);
  const target = groups.find(group => group.id === initialCreateResourceId && group.resource);
  const createResource = dialog?.kind === 'creating' ? resources.find(resource => resource.id === dialog.resourceId) : undefined;

  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  useLayoutEffect(() => {
    setExpandedIds(ids => retainCards(ids, groups));
  }, [groups]);

  useLayoutEffect(() => {
    if (initialCreateResourceId === undefined || createLinkHandled.current) return;
    createLinkHandled.current = true;
    if (!target) return;
    const id = target.id;
    setExpandedIds(ids => new Set(ids).add(id));
    document.getElementById('pat-resource-' + id)?.scrollIntoView({ block: 'start' });
    if (target.tokens.length < MAX_PERSONAL_TOKENS_PER_RESOURCE) openForResource(id);
  }, [createLinkHandled, initialCreateResourceId, target]);

  function openForResource(resourceId: string) {
    const openId = ++generation.current;
    currentOpenId.current = openId;
    dispatch({ type: 'open', openId, resourceId });
  }

  function close() {
    currentOpenId.current = undefined;
    dispatch({ type: 'close' });
  }

  return <section className="card" id="personal-tokens" aria-labelledby={headingId}>
    <div className="card-header">
      <div className="card-header-copy">
        <h2 id={headingId}>{t('apiResourceAccessTokens')}</h2>
        <p className="card-description">{t('personalAccessTokensDescription')}</p>
      </div>
    </div>
    {initialCreateResourceId !== undefined && !target && <div className="card-body">
      <Callout tone="warning" role="status">{t('personalTokenMissingAccessNotice')}</Callout>
    </div>}
    {groups.length > 0 && <div className="pat-resource-groups">
      {groups.map(group => <PersonalTokenResourceRow key={group.id} group={group}
        expanded={expandedIds.has(group.id)} toggle={() => setExpandedIds(ids => toggleCard(ids, group.id))}
        open={openForResource} revokeToken={revokeToken} />)}
    </div>}
    {dialog?.kind === 'creating' && createResource && <CreatePersonalTokenDialog resources={[createResource]} email={email}
      onClose={close} createToken={async (request, resourceName) => {
        const { openId } = dialog;
        const isStillOpen = () => mounted.current && currentOpenId.current === openId;
        const token = await createToken(request, isStillOpen);
        if (mounted.current) setExpandedIds(ids => new Set(ids).add(request.resource_id));
        if (isStillOpen()) {
          dispatch({ type: 'issued', openId, issued: { ...token, resource_name: resourceName } });
        }
      }} />}
    {dialog?.kind === 'issued' && <IssuedPersonalTokenDialog issued={dialog.issued} onClose={close} />}
  </section>;
}

export function personalTokenResourceId(resources: PersonalTokenResource[], selectedId = '') {
  return resources.length === 1 ? resources[0].id : selectedId;
}

export function defaultPersonalTokenScopes(resource?: PersonalTokenResource): string[] {
  return resource?.scopes.length === 1 ? [resource.scopes[0].name] : [];
}

type CreatePersonalTokenProps = {
  resources: PersonalTokenResource[];
  email: string;
  onClose: () => void;
  createToken: (request: PersonalTokenRequest, resourceName: string) => Promise<void>;
};

function CreatePersonalTokenDialog(props: CreatePersonalTokenProps) {
  const { t } = useI18n();
  return <ModalDialog open wide onClose={props.onClose} title={t('createPersonalAccessToken')}
    description={t('createPersonalAccessTokenDescription')}>
    <CreatePersonalTokenForm {...props} />
  </ModalDialog>;
}

export function CreatePersonalTokenForm({ resources, email, onClose, createToken }: CreatePersonalTokenProps) {
  const { t } = useI18n();
  const scopeHeadingId = useId();
  const [selection, setSelection] = useState<{ resourceId: string; scopes: string[] }>();
  const [name, setName] = useState('');
  const [expiresInDays, setExpiresInDays] = useState<'7' | '30' | '90'>('7');
  const resourceId = personalTokenResourceId(resources, selection?.resourceId);
  const selectedResource = resources.find(resource => resource.id === resourceId);
  const includesEmail = selectedResource?.access_token_format === 'jwt' && selectedResource.jwt_include_email;
  const scopes = selectedResource?.scopes ?? [];
  const selectedScopes = selection?.resourceId === resourceId
    ? scopes.map(scope => scope.name).filter(scope => selection.scopes.includes(scope))
    : defaultPersonalTokenScopes(selectedResource);

  function selectResource(id: string) {
    setSelection({ resourceId: id, scopes: defaultPersonalTokenScopes(resources.find(resource => resource.id === id)) });
  }

  function selectScopes(next: string[]) {
    setSelection({ resourceId, scopes: next });
  }

  return <Form submit={t('createToken')} disabled={!selectedResource || !name.trim() || selectedScopes.length === 0}
    extraActions={<button type="button" className="btn btn-secondary" onClick={onClose}>{t('cancel')}</button>}
    action={async () => {
      if (!selectedResource) return;
      await createToken({
        resource_id: selectedResource.id,
        name: name.trim(),
        scopes: selectedScopes,
        jwt_include_email: includesEmail,
        expires_in_days: Number(expiresInDays) as PersonalTokenRequest['expires_in_days'],
      }, selectedResource.name);
    }}>
    {resources.length > 1 && <SelectField name="resource_id" label={t('targetApiResourceLabel')} value={resourceId} required onChange={selectResource}>
      <option value="" disabled>{t('chooseAnApiResource')}</option>
      {resources.map(resource => <option key={resource.id} value={resource.id}>{resource.name}</option>)}
    </SelectField>}
    {selectedResource && <div className="field field-full">
      {resources.length === 1 && <span className="field-label">{t('targetApiResourceLabel')}</span>}
      <div className="pat-target-card">
        <div className="item-row-title"><strong>{selectedResource.name}</strong><FormatBadge format={selectedResource.access_token_format} /></div>
        <code className="pat-target-uri mono">{selectedResource.uri}</code>
      </div>
      <p className="field-help">{t('targetApiResourceHelp')}</p>
    </div>}
    {selectedResource && <div className="application-fields scope-checklist pat-scope-checklist" role="group" aria-labelledby={scopeHeadingId}>
      <div className="scope-checklist-header">
        <span className="field-label" id={scopeHeadingId}>{t('scopesForThisResource')} <span className="tab-count">{selectedScopes.length}/{scopes.length}</span></span>
        {scopes.length > 1 && <div className="scope-checklist-bulk">
          <button type="button" className="btn btn-ghost btn-sm" disabled={selectedScopes.length === scopes.length}
            onClick={() => selectScopes(scopes.map(scope => scope.name))}>{t('selectAll')}</button>
          <button type="button" className="btn btn-ghost btn-sm" disabled={selectedScopes.length === 0}
            onClick={() => selectScopes([])}>{t('clear')}</button>
        </div>}
      </div>
      <div className={'scope-checklist-list' + (scopes.length >= 6 ? ' is-scrollable' : '')}>
        {scopes.map(scope => <label className="check-row scope-check-row" key={scope.name}>
          <input type="checkbox" checked={selectedScopes.includes(scope.name)} onChange={event =>
            selectScopes(event.target.checked ? [...selectedScopes, scope.name] : selectedScopes.filter(value => value !== scope.name))} />
          <span className="scope-check-copy"><code>{scope.name}</code><span className="scope-check-desc">{scope.description}</span></span>
        </label>)}
      </div>
      {selectedScopes.length === 0 && <p className="field-help" role="status">{t('selectAtLeastOneScope')}</p>}
    </div>}
    <Field name="name" label={t('tokenName')} value={name} onChange={setName} maxLength={100}
      placeholder={t('tokenNamePlaceholder')} help={t('tokenNameHelp')} />
    <SegmentedControl label={t('expiration')} value={expiresInDays} onChange={setExpiresInDays}
      options={[
        { value: '7', label: t('duration7Days') },
        { value: '30', label: t('duration30Days') },
        { value: '90', label: t('duration90Days') },
      ]} />
    {selectedResource?.access_token_format === 'jwt' && <Callout tone="info">
      {includesEmail ? <ul className="consent-disclosure-list">
        <li>{t('personalTokenEmailDisclosure', { resource: selectedResource.name, email })}</li>
        <li>{t('personalTokenJwtCacheNotice')}</li>
      </ul> : t('personalTokenJwtCacheNotice')}
    </Callout>}
  </Form>;
}

export function personalTokenMcpConfig(issued: TokenDelivery) {
  const slug = issued.resource_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'mcp';
  return JSON.stringify({
    mcpServers: { [slug]: { url: issued.resource_uri, headers: { Authorization: 'Bearer ' + issued.token } } },
  }, null, 2);
}

function IssuedPersonalTokenDialog({ issued, onClose }: { issued: TokenDelivery; onClose: () => void }) {
  const { t, formatDateTime } = useI18n();
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'manual'>('idle');
  const snippetRef = useRef<HTMLElement>(null);
  const authorization = 'Bearer ' + issued.token;
  const jsonSnippet = personalTokenMcpConfig(issued);

  async function copySnippet() {
    try {
      await navigator.clipboard.writeText(jsonSnippet);
      setCopyStatus('copied');
    } catch {
      const selection = window.getSelection();
      if (selection && snippetRef.current) {
        const range = document.createRange();
        range.selectNodeContents(snippetRef.current);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      setCopyStatus('manual');
    }
  }

  return <Delivery primaryClose closeLabel={t('done')} title={t('personalTokenCreatedTitle')}
    description={t('personalTokenShownOnceSubtitle')} close={onClose}>
    <Callout tone="warning" title={t('copyNowShownOnceOnly')}>{t('personalTokenNotStoredNotice')}</Callout>
    <dl className="surface-inset pat-resource-summary">
      <div><dt className="kv-label">{t('tokenName')}</dt><dd>{issued.name}</dd></div>
      <div><dt className="kv-label">{t('targetResource')}</dt><dd>{issued.resource_name} <code>{issued.resource_uri}</code></dd></div>
      <div><dt className="kv-label">{t('accessTokenFormat')}</dt><dd><FormatBadge format={issued.access_token_format} /></dd></div>
      <div><dt className="kv-label">{t('expires')}</dt><dd><time dateTime={issued.expires_at}>{formatDateTime(issued.expires_at)}</time></dd></div>
    </dl>
    <CopyValueField label={t('personalAccessToken')} value={issued.token} />
    <details className="disclosure">
      <summary><span>{t('mcpClientConfigExample')}</span><Icon name="chevron-down" size={16} /></summary>
      <div className="disclosure-body">
        <CopyValueField label={t('authorizationHeader')} value={authorization} />
        <div className="pat-snippet">
          <div className="pat-snippet-header">
            <span className="field-label">{t('mcpConfigJson')}</span>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => void copySnippet()}>
              <Icon name={copyStatus === 'copied' ? 'check' : 'copy'} size={15} />
              {t(copyStatus === 'copied' ? 'copied' : 'copy')}
            </button>
          </div>
          <pre className="pat-snippet-pre mono"><code ref={snippetRef}>{jsonSnippet}</code></pre>
          {copyStatus !== 'idle' && <p className="field-help" role="status">
            {t(copyStatus === 'copied' ? 'copiedToClipboard' : 'copyTheValueManually')}
          </p>}
        </div>
      </div>
    </details>
  </Delivery>;
}
