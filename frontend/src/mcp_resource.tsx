import { useI18n } from './i18n/context';
import { useState, type ReactNode } from 'react';
import { SecretRotation, type SecretChange } from './secret_rotation';
import { CopyValueField, Form, Icon, SelectField, StatusBadge } from './shared';
import { ApplicationHeader, type ApplicationScope, type ApplicationWrite, type Resource, type ResourceSource } from './applications';

type PermissionMember = { id: string; email: string; disabled: boolean };
type PermissionGroup = { id: string; name: string };

export type GroupedPermissionSource = {
  key: string;
  kind: 'member' | 'group';
  subject: string;
  label: string;
  disabled: boolean;
  scopes: string[];
};

export function groupPermissionSources(
  sources: readonly ResourceSource[],
  resourceScopes: readonly ApplicationScope[],
  memberById: ReadonlyMap<string, Pick<PermissionMember, 'email' | 'disabled'>>,
  groupById: ReadonlyMap<string, Pick<PermissionGroup, 'name'>>,
): GroupedPermissionSource[] {
  const entries = new Map<string, { entry: GroupedPermissionSource; scopes: Set<string> }>();
  const scopeOrder = new Map(resourceScopes.map(({ scope }, index) => [scope, index]));
  for (const { kind, subject, scope } of sources) {
    const key = kind + ':' + subject;
    let source = entries.get(key);
    if (!source) {
      const member = kind === 'member' ? memberById.get(subject) : undefined;
      const label = (kind === 'member' ? member?.email : groupById.get(subject)?.name) ?? subject;
      source = { entry: { key, kind, subject, label, disabled: member?.disabled ?? false, scopes: [] }, scopes: new Set() };
      entries.set(key, source);
    }
    source.scopes.add(scope);
  }
  return [...entries.values()].map(({ entry, scopes }) => {
    entry.scopes = [...scopes].sort((a, b) =>
      (scopeOrder.get(a) ?? resourceScopes.length) - (scopeOrder.get(b) ?? resourceScopes.length) || a.localeCompare(b));
    return entry;
  }).sort((a, b) => a.kind.localeCompare(b.kind) || a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }));
}

type PermissionEditor = { kind: 'add'; subject: string; scopes: string[] } | { kind: 'edit'; key: string; scopes: string[] };

function sameScopeSet(a: string[], b: string[]) {
  return a.length === b.length && a.every(scope => b.includes(scope));
}

function ScopeChecklist({ scopes, selected, onChange }: {
  scopes: ApplicationScope[];
  selected: string[];
  onChange: (scopes: string[]) => void;
}) {
  const { t } = useI18n();
  return <fieldset className="application-fields scope-checklist">
    <legend className="field-label">{t('scopes')} <span className="tab-count">{selected.length}/{scopes.length}</span></legend>
    {scopes.length > 1 && <div className="scope-checklist-header">
      <div className="scope-checklist-bulk">
        <button type="button" className="btn btn-ghost btn-sm" disabled={selected.length === scopes.length}
          onClick={() => onChange(scopes.map(({ scope }) => scope))}>{t('selectAll')}</button>
        <button type="button" className="btn btn-ghost btn-sm" disabled={!selected.length}
          onClick={() => onChange([])}>{t('clear')}</button>
      </div>
    </div>}
    <div className={scopes.length >= 6 ? 'scope-checklist-list is-scrollable' : 'scope-checklist-list'}>
      {scopes.map(({ scope, description }) => <label className="check-row scope-check-row" key={scope}>
        <input type="checkbox" checked={selected.includes(scope)} onChange={event =>
          onChange(event.target.checked ? [...selected, scope] : selected.filter(value => value !== scope))} />
        <span className="scope-check-copy"><code>{scope}</code><span className="scope-check-desc">{description}</span></span>
      </label>)}
    </div>
  </fieldset>;
}

function ResourceEndpoints({ resource, issuer }: { resource: Resource; issuer: string }) {
  const { t } = useI18n();
  const jwt = resource.access_token_format === 'jwt';

  return (
    <div className="application-endpoints">
      <CopyValueField label={t('resourceURI')} value={resource.uri} />
      {jwt
        ? <CopyValueField label={t('jwksURL')} value={issuer + '/oauth/jwks'} />
        : <CopyValueField label={t('resourceID')} value={resource.id} />}
      <CopyValueField label={t('issuerURL')} value={issuer} />
      {resource.allow_dynamic_registration &&
        <CopyValueField label={t('registrationEndpoint')} value={issuer + '/oauth/register'} />}
      <details className="disclosure">
        <summary><span>{t(jwt ? 'protocolEndpoints' : 'protocolDiscovery')}</span><Icon name="chevron-down" size={16} /></summary>
        <div className="disclosure-body">
          <CopyValueField label={t('oauthMetadataURL')} value={issuer + '/.well-known/oauth-authorization-server'} />
          {jwt && <CopyValueField label={t('resourceID')} value={resource.id} />}
        </div>
      </details>
    </div>
  );
}

export function ResourceCard({
  resource, issuer, memberById, groupById, active, actions, addClient, editClient, change, changeSecret,
}: {
  resource: Resource;
  issuer: string;
  memberById: ReadonlyMap<string, PermissionMember>;
  groupById: ReadonlyMap<string, PermissionGroup>;
  active: boolean;
  actions: ReactNode;
  addClient: () => void;
  editClient: (id: string) => void;
  change: ApplicationWrite;
  changeSecret: (name: string, body: SecretChange) => Promise<void>;
}) {
  const { t } = useI18n();
  const { clients, sources, connections } = resource;
  const [editor, setEditor] = useState<PermissionEditor | null>(null);
  const groupedSources = groupPermissionSources(sources, resource.scopes, memberById, groupById);
  const assigned = new Set(groupedSources.map(entry => entry.key));
  const unassignedGroups = [...groupById.values()].filter(group => !assigned.has('group:' + group.id))
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const unassignedMembers = [...memberById.values()].filter(member => !assigned.has('member:' + member.id))
    .sort((a, b) => a.email.localeCompare(b.email, undefined, { sensitivity: 'base' }));
  const unassignedSubjects = new Set([
    ...unassignedGroups.map(group => 'group:' + group.id),
    ...unassignedMembers.map(member => 'member:' + member.id),
  ]);
  const addSubject = editor?.kind === 'add' && unassignedSubjects.has(editor.subject) ? editor.subject : '';
  const unassignedCount = unassignedGroups.length + unassignedMembers.length;
  const validScopes = resource.scopes.map(({ scope }) => scope).filter(scope => editor?.scopes.includes(scope));
  const cancel = <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditor(null)}>{t('cancel')}</button>;

  async function savePermissions(kind: string, subject: string, scopes: string[]) {
    await change('/mcp/access', { resource: resource.id, kind, subject, scopes });
    setEditor(current => current === editor ? null : current);
  }

  const endpoint = `/resources/${resource.id}`;
  return (
    <section className="card" id={'resource-' + resource.id} tabIndex={-1} aria-label={resource.name}>
      <ApplicationHeader name={resource.name} enabled={resource.enabled} badge={t('apiResource')} launchUrl={resource.launch_url || undefined} actions={actions}
        meta={<>
          <span>{t(resource.access_token_format === 'jwt' ? 'jwtTokenBadge' : 'opaqueTokenBadge')}</span>
          {resource.allow_dynamic_registration && <span>{t('dynamicRegistrationBadge')}</span>}
          {resource.allow_dynamic_offline && <span>{t('dynamicOfflineBadge')}</span>}
          {resource.jwt_include_email && <span>{t('jwtEmailClaimBadge')}</span>}
        </>} />
      <div className="card-body">
        <ResourceEndpoints resource={resource} issuer={issuer} />
      {/* Defined Scopes */}
      <div>
        <h3 style={{ fontSize: 'var(--text-body)', color: 'var(--ink-muted)', marginBottom: '0.5rem' }}>
          {t('definedScopes')}
        </h3>
        <ul className="scope-list">
          {resource.scopes.map(scope => (
            <li className="scope-item" key={scope.scope}>
              <span>{scope.description}</span>
              <code>{scope.scope}</code>
            </li>
          ))}
        </ul>
      </div>

      {resource.access_token_format === 'opaque' && <SecretRotation
        object={resource}
        kind="mcp-resource"
        active={active}
        change={changeSecret}
      />}

      {/* 2-Column Permission Sources + Active Member Connections */}
      <div className="form-grid-2">
        <div className="surface-inset">
          <div className="permission-panel-header">
            <h3>{t('permissionSources')}</h3>
            {active && resource.scopes.length > 0 && unassignedCount > 0 &&
              <button type="button" className="btn btn-secondary btn-sm" aria-expanded={editor?.kind === 'add'}
                onClick={() => setEditor(editor?.kind === 'add' ? null : {
                  kind: 'add', subject: '', scopes: resource.scopes.length === 1 ? [resource.scopes[0].scope] : [],
                })}>
                <Icon name="plus" size={15} /> {t('addPermission')}
              </button>}
          </div>
          {active && editor?.kind === 'add' && unassignedCount > 0 && <div className="permission-add-panel">
            <Form submit={t('assignPermissions')} size="sm"
              disabled={!addSubject || validScopes.length === 0} extraActions={cancel}
              action={async () => {
                const [kind, subject] = addSubject.split(':');
                await savePermissions(kind, subject, validScopes);
              }}>
              <SelectField name="subject" label={t('memberOrGroup')} value={addSubject} required compact
                onChange={subject => setEditor({ ...editor, subject })}>
                <option value="" disabled>{t('chooseAMemberOrGroup')}</option>
                {unassignedGroups.length > 0 && <optgroup label={t('groups')}>
                  {unassignedGroups.map(group => <option key={group.id} value={'group:' + group.id}>
                    {t('group2')} {group.name}
                  </option>)}
                </optgroup>}
                {unassignedMembers.length > 0 && <optgroup label={t('members')}>
                  {unassignedMembers.map(member => <option key={member.id} value={'member:' + member.id}>{member.email}</option>)}
                </optgroup>}
              </SelectField>
              <ScopeChecklist scopes={resource.scopes} selected={validScopes}
                onChange={scopes => setEditor({ ...editor, scopes })} />
              {addSubject && validScopes.length === 0 &&
                <p className="field-help" role="status">{t('selectAtLeastOneScope')}</p>}
            </Form>
          </div>}
          {!groupedSources.length ? <p className="field-help">{t('noPermissionsAssigned')}</p> :
            <ul className="item-list item-list-bordered">
              {groupedSources.map(entry => {
                const isEditing = active && editor?.kind === 'edit' && editor.key === entry.key;
                return <li key={entry.key}>
                  <div className="item-row item-row-compact permission-source-row">
                    <div className="item-row-main">
                      <div className="item-row-title">
                        <span><span className="permission-subject-kind">{t(entry.kind === 'member' ? 'member' : 'group2')}</span>{' '}{entry.label}</span>
                        {entry.disabled && <span className="tag tag-danger">{t('unavailableMemberDisabled')}</span>}
                      </div>
                      <div className="tag-list permission-scope-tags">{entry.scopes.map(scope => <code key={scope}>{scope}</code>)}</div>
                    </div>
                    {active && <div className="btn-group permission-row-actions">
                      <button type="button" className="btn btn-secondary btn-sm" aria-expanded={isEditing}
                        onClick={() => setEditor(isEditing ? null : { kind: 'edit', key: entry.key, scopes: entry.scopes })}>
                        {t('edit')}
                      </button>
                      <Form variant="ghost-danger" size="sm" className="form-inline-action" submit={t('remove')}
                        action={async () => {
                          await change('/mcp/access', { resource: resource.id, kind: entry.kind, subject: entry.subject, scopes: [] });
                          setEditor(current => current?.kind === 'edit' && current.key === entry.key ? null : current);
                        }} />
                    </div>}
                  </div>
                  {isEditing && <div className="row-action-panel">
                    <Form submit={t(validScopes.length ? 'saveChanges' : 'removeAllPermissions')}
                      variant={validScopes.length ? 'primary' : 'danger'} size="sm"
                      disabled={sameScopeSet(validScopes, entry.scopes)} extraActions={cancel}
                      action={() => savePermissions(entry.kind, entry.subject, validScopes)}>
                      <ScopeChecklist scopes={resource.scopes} selected={validScopes}
                        onChange={scopes => setEditor({ ...editor, scopes })} />
                      {!validScopes.length && <p className="field-help" role="status">{t('clearingAllScopesRemovesPermission')}</p>}
                    </Form>
                  </div>}
                </li>;
              })}
            </ul>}
        </div>

        <div className="surface-inset">
          <div className="permission-panel-header"><h3>{t('memberConnections')}</h3></div>
          {!connections.length ? (
            <p className="field-help">{t('noMemberConnections')}</p>
          ) : (
            <ul className="item-list item-list-bordered">
              {connections.map(connection => (
                <li className="item-row item-row-compact" key={connection.id}>
                  <div className="item-row-main">
                    <div className="item-row-title" style={{ fontSize: 'var(--text-sm)' }}>
                      <span>{connection.member}</span>
                      {connection.offline_until && (
                        <StatusBadge tone="info">
                          {t('offlineAccess')}
                        </StatusBadge>
                      )}
                    </div>
                    <div className="item-row-meta">
                      <span>{connection.client}</span>
                      <span>·</span>
                      <span>{connection.scopes.join(' · ')}</span>
                    </div>
                  </div>
                  {active && (
                    <Form
                      variant="ghost-danger"
                      size="sm"
                      className="form-inline-action"
                      submit={t('disconnectMember')}
                      action={() => change(endpoint + '/disconnect', { id: connection.id })}
                    />
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

        <div className="form-stack">
          <div className="item-row">
            <h3>{t('authorizedApplications')}</h3>
            {active && <button type="button" className="btn btn-secondary btn-sm" onClick={addClient}>
              <Icon name="plus" size={15} /> {t('addClientForResource')}
            </button>}
          </div>
          {clients.length === 0 && <p className="field-help">{t('noClientsRegistered')}</p>}
          {clients.map(client => (
            <div className="surface-inset" key={client.id}>
              <div className="item-row-title">
                <h4>{client.name}</h4>
                <StatusBadge tone={client.enabled ? 'success' : 'neutral'}>
                  {client.enabled ? t('enabled') : t('disabled')}
                </StatusBadge>
              </div>
              <div className="meta-inline">
                {client.dynamic && <span>{t('dynamicClientBadge')}</span>}
                <span className="mono">{client.token_endpoint_auth_method}</span>
                {client.allow_offline && <span>{t('offlineAllowed')}</span>}
              </div>
              <div className="tag-list">{client.scopes.map(scope => <code key={scope}>{scope}</code>)}</div>
              {active && (
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => editClient(client.id)}>
                  {t('editApplication')}
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
