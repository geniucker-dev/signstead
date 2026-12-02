import { useI18n } from './i18n/context';
import type { ReactNode } from 'react';
import { SecretRotation, type SecretChange } from './secret_rotation';
import { CopyValueField, Form, Icon, SelectField, StatusBadge } from './shared';
import { ApplicationHeader, type ApplicationWrite, type Resource } from './applications';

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
  memberById: ReadonlyMap<string, { id: string; email: string; disabled: boolean }>;
  groupById: ReadonlyMap<string, { id: string; name: string }>;
  active: boolean;
  actions: ReactNode;
  addClient: () => void;
  editClient: (id: string) => void;
  change: ApplicationWrite;
  changeSecret: (name: string, body: SecretChange) => Promise<void>;
}) {
  const { t } = useI18n();
  const { clients, sources, connections } = resource;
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
          <h3 style={{ fontSize: 'var(--text-body)' }}>{t('permissionSources')}</h3>
          {!sources.length ? (
            <p className="field-help">{t('noPermissionsAssigned')}</p>
          ) : (
            <ul className="item-list item-list-bordered">
              {sources.map(source => {
                const member =
                  source.kind === 'member'
                    ? memberById.get(source.subject)
                    : undefined;
                const name =
                  source.kind === 'member'
                    ? member?.email
                    : groupById.get(source.subject)?.name;
                return (
                  <li
                    className="item-row item-row-compact"
                    key={source.kind + source.subject + source.scope}
                  >
                    <div className="item-row-main">
                      <div className="item-row-title" style={{ fontSize: 'var(--text-sm)' }}>
                        <span>
                          {source.kind === 'member' ? t('member') : t('group2')}{' '}
                          {name}
                        </span>
                        <code>{source.scope}</code>
                      </div>
                      {member?.disabled && (
                        <span className="tag tag-danger">
                          {t('unavailableMemberDisabled')}
                        </span>
                      )}
                    </div>
                    {active && (
                      <Form
                        variant="ghost"
                        size="sm"
                        className="form-inline-action"
                        submit={t('removeResourcePermission')}
                        action={() =>
                          change('/mcp/access', {
                            ...source,
                            resource: resource.id,
                            allow: false,
                          })
                        }
                      />
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          {active && (memberById.size > 0 || groupById.size > 0) && (
            <Form
              variant="secondary"
              size="sm"
              submit={t('assignResourcePermission')}
              action={fields => {
                const [kind, subject] = fields.subject.split(':');
                return change('/mcp/access', {
                  resource: resource.id,
                  scope: fields.scope,
                  kind,
                  subject,
                  allow: true,
                });
              }}
            >
              <SelectField
                name="subject"
                label={t('memberOrGroup')}
                required
                compact
                defaultValue=""
              >
                <option value="" disabled>
                  {t('chooseAMemberOrGroup')}
                </option>
                {[...memberById.values()].map(user => (
                  <option key={user.id} value={'member:' + user.id}>
                    {user.email}
                  </option>
                ))}
                {[...groupById.values()].map(group => (
                  <option key={group.id} value={'group:' + group.id}>
                    {t('group2')} {group.name}
                  </option>
                ))}
              </SelectField>
              <SelectField
                name="scope"
                label={t('permissionScope')}
                required
                compact
                defaultValue=""
              >
                <option value="" disabled>
                  {t('chooseAScope')}
                </option>
                {resource.scopes.map(scope => (
                  <option key={scope.scope} value={scope.scope}>
                    {scope.scope}
                  </option>
                ))}
              </SelectField>
            </Form>
          )}
        </div>

        <div className="surface-inset">
          <h3 style={{ fontSize: 'var(--text-body)' }}>{t('memberConnections')}</h3>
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
