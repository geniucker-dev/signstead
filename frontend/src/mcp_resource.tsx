import { useI18n } from './i18n/context';
import { useState, type ReactNode } from 'react';
import { SecretRotation, type SecretChange } from './secret_rotation';
import { Callout, CopyValueField, Field, Form, Icon, SelectField, StatusBadge } from './shared';
import {
  ApplicationHeader, ClientEndpoints, RemoveApplication, ResourceClientEditor,
  type ApplicationRegister, type ApplicationWrite, type ResourceApplication, type ResourceClient,
} from './applications';

export function ResourceCard({
  application, issuer, members, groups, active, actions, remove, modalReauth,
  onModalOpenChange, register, change, changeSecret,
}: {
  application: ResourceApplication;
  issuer?: string | null;
  members: { id: string; email: string; disabled: boolean }[];
  groups: { id: string; name: string }[];
  active: boolean;
  actions: ReactNode;
  remove: ReactNode;

  modalReauth: ReactNode;
  onModalOpenChange: (open: boolean) => void;
  register: ApplicationRegister;
  change: ApplicationWrite;
  changeSecret: (name: string, body: SecretChange) => Promise<void>;
}) {
  const { t } = useI18n();

  const { resource, clients, sources, connections } = application;
  const endpoint = `/applications/${application.id}`;
  const clientsEndpoint = endpoint + '/resource/clients';
  type ClientDialog = { kind: 'add' } | { kind: 'edit' | 'delete'; client: ResourceClient };
  const [dialog, setDialog] = useState<ClientDialog & { application: ResourceApplication }>();
  const close = () => {
    setDialog(undefined);
    onModalOpenChange(false);
  };
  const open = (next: ClientDialog) => {
    setDialog({ ...next, application });
    onModalOpenChange(true);
  };
  return (
    <section className="card" aria-label={application.name}>
      <ApplicationHeader application={application} actions={actions} />
      <div className="card-body">
        <ClientEndpoints id={resource.id} issuer={issuer} resource />
        <CopyValueField label={t('resourceURI')} value={resource.uri} />
      {/* Defined Scopes */}
      <div>
        <h3 style={{ fontSize: '0.875rem', color: 'var(--ink-muted)', marginBottom: '0.5rem' }}>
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

      {/* Secret Rotation */}
      <SecretRotation
        object={resource}
        kind="mcp-resource"
        active={active}
        change={changeSecret}
      />

      {/* 2-Column Permission Sources + Active Member Connections */}
      <div className="form-grid-2">
        <div className="surface-inset">
          <h3 style={{ fontSize: '0.9rem' }}>{t('permissionSources')}</h3>
          {!sources.length ? (
            <p className="field-help">{t('noPermissionsAssigned')}</p>
          ) : (
            <ul className="item-list item-list-bordered">
              {sources.map(source => {
                const member =
                  source.kind === 'member'
                    ? members.find(user => user.id === source.subject)
                    : undefined;
                const name =
                  source.kind === 'member'
                    ? member?.email
                    : groups.find(group => group.id === source.subject)?.name;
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

          {active && (members.length > 0 || groups.length > 0) && (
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
                {members.map(user => (
                  <option key={user.id} value={'member:' + user.id}>
                    {user.email}
                  </option>
                ))}
                {groups.map(group => (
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
          <h3 style={{ fontSize: '0.9rem' }}>{t('memberConnections')}</h3>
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
                        <StatusBadge tone="info" dot={false}>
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
                      variant="danger-outline"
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
            <h3>{t('oauthClients')}</h3>
            {active && <button type="button" className="btn btn-secondary btn-sm" onClick={() => open({ kind: 'add' })}>
              <Icon name="plus" size={15} /> {t('addClient')}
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
                <StatusBadge tone="neutral" dot={false}>{client.token_endpoint_auth_method}</StatusBadge>
                {client.allow_offline && <StatusBadge tone="info" dot={false}>{t('offlineAllowed')}</StatusBadge>}
              </div>
              <ClientEndpoints id={client.id} redirectUris={client.redirect_uris} />
              <div className="tag-list">{client.scopes.map(scope => <code key={scope}>{scope}</code>)}</div>
              {client.client_type === 'confidential_web' && (
                <SecretRotation object={client} kind="mcp-client" active={active} change={changeSecret} />
              )}
              {active && (
                <div className="btn-group">
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => open({ kind: 'edit', client })}>{t('editClient')}</button>
                  <Form variant="secondary" size="sm" className="form-inline-action"
                    submit={client.enabled ? t('disable') : t('enable')}
                    action={() => change(clientsEndpoint + '/' + client.id, {
                      revision: application.revision, enabled: !client.enabled,
                    }, 'PATCH')} />
                  <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => open({ kind: 'delete', client })}>{t('deleteClient')}</button>
                </div>
              )}
            </div>
          ))}
        </div>
        {remove}
      </div>
      {dialog?.kind === 'delete' ? (
        <RemoveApplication name={dialog.client.name} client close={close} reauth={modalReauth}
          remove={() => change(clientsEndpoint + '/' + dialog.client.id, { revision: dialog.application.revision }, 'DELETE')} />
      ) : dialog && (
        <ResourceClientEditor application={dialog.application} client={dialog.kind === 'edit' ? dialog.client : undefined}
          close={close} reauth={modalReauth} register={register} save={change} />
      )}
    </section>
  );
}
