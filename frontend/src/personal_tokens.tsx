import { useId, useLayoutEffect, useReducer, useRef, useState } from 'react';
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
type TokenDialog = { kind: 'creating'; openId: number } | { kind: 'issued'; issued: TokenDelivery } | null;
type TokenDialogAction = { type: 'open'; openId: number } | { type: 'issued'; openId: number; issued: TokenDelivery } | { type: 'close' };

export function updateTokenDialog(state: TokenDialog, action: TokenDialogAction): TokenDialog {
  switch (action.type) {
    case 'open': return { kind: 'creating', openId: action.openId };
    case 'issued': return state?.kind === 'creating' && state.openId === action.openId
      ? { kind: 'issued', issued: action.issued } : state;
    case 'close': return null;
  }
}

function FormatBadge({ format }: { format: TokenFormat }) {
  const { t } = useI18n();
  return <span className="tag">{t(format === 'jwt' ? 'jwtTokenBadge' : 'opaqueTokenBadge')}</span>;
}

export function PersonalTokensSection({ resources, tokens, email, createToken, revokeToken }: {
  resources: PersonalTokenResource[];
  tokens: MemberPersonalToken[];
  email: string;
  createToken: CreateToken;
  revokeToken: (id: string) => Promise<void>;
}) {
  const { t, formatDateTime, formatRich } = useI18n();
  const headingId = useId();
  const [dialog, dispatch] = useReducer(updateTokenDialog, null);
  const mounted = useRef(false);
  const generation = useRef(0);
  const currentOpenId = useRef<number | undefined>(undefined);

  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  function open() {
    const openId = ++generation.current;
    currentOpenId.current = openId;
    dispatch({ type: 'open', openId });
  }

  function close() {
    currentOpenId.current = undefined;
    dispatch({ type: 'close' });
  }

  function time(date: string) {
    return <time dateTime={date}>{formatDateTime(date)}</time>;
  }

  return <section className="card" aria-labelledby={headingId}>
    <div className="card-header">
      <div className="card-header-copy">
        <h2 id={headingId}>{t('personalAccessTokens')}</h2>
        <p className="card-description">{t('personalAccessTokensDescription')}</p>
      </div>
      {resources.length > 0 && <button type="button" className="btn btn-secondary btn-sm" onClick={open}>
        <Icon name="plus" size={15} />{t('createPersonalToken')}
      </button>}
    </div>
    {tokens.length === 0 ? <div className="card-body">
      <p className="field-help">{t('noPersonalAccessTokensMember')}</p>
    </div> : <ul className="item-list">
      {tokens.map(token => <li key={token.id} className="item-row">
        <div className="item-row-main">
          <div className="item-row-title"><span>{token.name}</span><FormatBadge format={token.access_token_format} /></div>
          <div className="item-row-meta"><span>{token.resource_name}</span><code>{token.resource_uri}</code></div>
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
    {dialog?.kind === 'creating' && <CreatePersonalTokenDialog resources={resources} email={email}
      onClose={close} createToken={async (request, resourceName) => {
        const { openId } = dialog;
        const isStillOpen = () => mounted.current && currentOpenId.current === openId;
        const token = await createToken(request, isStillOpen);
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
    {resources.length === 1 && selectedResource && <div className="surface-inset pat-resource-summary">
      <div className="item-row-title"><span>{selectedResource.name}</span><FormatBadge format={selectedResource.access_token_format} /></div>
      <code>{selectedResource.uri}</code>
    </div>}
    {resources.length > 1 && <SelectField name="resource_id" label={t('apiResource')} value={resourceId} required onChange={selectResource}>
      <option value="" disabled>{t('chooseAnApiResource')}</option>
      {resources.map(resource => <option key={resource.id} value={resource.id}>{resource.name}</option>)}
    </SelectField>}
    {selectedResource && <fieldset className="application-fields scope-checklist">
      <legend className="field-label">{t('scopes')} <span className="tab-count">{selectedScopes.length}/{scopes.length}</span></legend>
      {scopes.length > 1 && <div className="scope-checklist-header">
        <div className="scope-checklist-bulk">
          <button type="button" className="btn btn-ghost btn-sm" disabled={selectedScopes.length === scopes.length}
            onClick={() => selectScopes(scopes.map(scope => scope.name))}>{t('selectAll')}</button>
          <button type="button" className="btn btn-ghost btn-sm" disabled={selectedScopes.length === 0}
            onClick={() => selectScopes([])}>{t('clear')}</button>
        </div>
      </div>}
      <div className={'scope-checklist-list' + (scopes.length >= 6 ? ' is-scrollable' : '')}>
        {scopes.map(scope => <label className="check-row scope-check-row" key={scope.name}>
          <input type="checkbox" checked={selectedScopes.includes(scope.name)} onChange={event =>
            selectScopes(event.target.checked ? [...selectedScopes, scope.name] : selectedScopes.filter(value => value !== scope.name))} />
          <span className="scope-check-copy"><code>{scope.name}</code><span className="scope-check-desc">{scope.description}</span></span>
        </label>)}
      </div>
      {selectedScopes.length === 0 && <p className="field-help" role="status">{t('selectAtLeastOneScope')}</p>}
    </fieldset>}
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
