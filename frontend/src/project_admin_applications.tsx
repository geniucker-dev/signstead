import { memo, useMemo } from 'react';
import type { AppsTab, CardTarget } from './card_navigation';
import { ApplicationHeader, CardSection, ClientEndpoints, type Application } from './applications';
import { useI18n } from './i18n/context';
import { SecretField, SecretRotation, type RevealSecret, type SecretChange } from './secret_rotation';
import { Callout, EmptyState, Form, Icon, SelectField } from './shared';
import type { ApplicationDialog, ChangeProject, Details, WorkspaceIndex } from './project_admin_types';

type ApplicationActions = {
  changeProject: ChangeProject;
  changeSecret: (body: SecretChange) => Promise<void>;
  revealSecret: RevealSecret;
  openCard: (target: CardTarget, tab?: AppsTab) => void;
};

type ApplicationCardProps = ApplicationActions & {
  details: Details;
  index: WorkspaceIndex;
  application: Application;
  expanded: boolean;
  onToggle: (id: string) => void;
  onDialog: (dialog: ApplicationDialog) => void;
};

function ApplicationCardContent({
  details, index, application, expanded, onToggle, onDialog, changeProject, changeSecret, revealSecret, openCard,
}: ApplicationCardProps) {
  const { t, formatPlural } = useI18n();
  const { project } = details;
  const { memberById, groupById, directGrantsByClient, groupGrantsByClient, accessByClientUser } = index;
  const active = project.state === 'active';
  const endpoint = `/applications/${application.id}`;
  const lifecycle = expanded && active && (
    <div className="card-footer card-lifecycle-footer">
      <Form size="sm" variant={application.enabled ? 'ghost-danger' : 'secondary'}
        className="form-inline-action"
        submit={application.enabled ? t('disable') : t('enable')}
        action={() => changeProject(endpoint, { revision: application.revision, enabled: !application.enabled }, 'PATCH')} />
      <button type="button" className="btn btn-ghost-danger btn-sm" onClick={() => onDialog({ kind: 'delete', application })}>
        {t(application.dynamic ? 'deleteConnector' : 'deleteApplication')}
      </button>
    </div>
  );
  const client = application;
  const websiteConnections = expanded ? client.connections.filter(connection => connection.kind === 'website') : [];
  const resourceConnections = expanded ? client.connections.filter(connection => connection.kind === 'resource') : [];
  const directGrants = directGrantsByClient.get(client.id);
  const groupGrants = groupGrantsByClient.get(client.id);
  const accessByUser = accessByClientUser.get(client.id);
  const unassignedGroups = expanded && client.oidc_enabled ? details.groups.filter(group => !groupGrants?.has(group.id)) : [];
  const unassignedMembers = expanded && client.oidc_enabled ? details.members.filter(member => !directGrants?.has(member.id)) : [];
  const cardId = 'application-' + client.id;
  const kind = client.oidc_enabled ? 'website' : 'mcp-client';
  const confidential = !client.dynamic && client.client_type === 'confidential_web';
  const resourceCount = client.resource_grants.length;
  const connectedMemberCount = useMemo(() => {
    if (!client.dynamic && client.oidc_enabled) return 0;
    const members = new Set<string>();
    for (const connection of client.connections) {
      if (connection.kind === 'resource') members.add(connection.user_id);
    }
    return members.size;
  }, [client]);
  const callback = client.dynamic ? client.redirect_uris[0] : undefined;
  let callbackHost = callback;
  if (callback) {
    try { callbackHost = new URL(callback).host || callback; } catch { /* Legacy URI */ }
  }
  const endpoints = expanded && <ClientEndpoints id={client.id} issuer={client.dynamic ? null : project.issuer}
    redirectUris={client.redirect_uris} apiClient={!client.oidc_enabled}
    secretSlot={confidential && <SecretField label={t(client.oidc_enabled ? 'clientSecret' : 'mcpClientSecret')}
      object={client} kind={kind} active={active} sessionKey={details.current_session_id} reveal={revealSecret} />} />;
  return (
    <section className={`card card-collapsible${expanded ? ' is-expanded' : ''}`} key={client.id}
      id={cardId} tabIndex={-1} aria-label={client.name}>
      <ApplicationHeader name={client.name} enabled={client.enabled} cardId={cardId} expanded={expanded}
        onToggle={() => onToggle(client.id)}
        copyValue={client.id} copyLabel={t('copyID')}
        actions={active && <button type="button" className="btn btn-secondary btn-sm"
          onClick={() => onDialog({ kind: 'edit', application })}>{t('edit')}</button>}
        meta={<>
          <span>{t(client.dynamic ? 'dynamicClientBadge' : !client.oidc_enabled ? 'apiClientBadge' :
            client.client_type === 'native_public' ? 'nativeApplication' : 'webClientBadge')}</span>
          <span className="mono">{client.token_auth_method}</span>
          {client.dynamic && callbackHost && <span className="mono">{callbackHost}
            {client.redirect_uris.length > 1 ? ` +${client.redirect_uris.length - 1}` : ''}
          </span>}
          {!client.dynamic && client.oidc_enabled && <span>
            {formatPlural(accessByUser?.size ?? 0, { one: 'summaryMembersOne', other: 'summaryMembersOther' })}
          </span>}
          {(client.dynamic || !client.oidc_enabled || resourceCount > 0) && <span>
            {formatPlural(resourceCount, { one: 'summaryResourcesOne', other: 'summaryResourcesOther' })}
          </span>}
          {(client.dynamic || !client.oidc_enabled) && <span>
            {formatPlural(connectedMemberCount,
              { one: 'summaryConnectedMembersOne', other: 'summaryConnectedMembersOther' })}
          </span>}
          {!client.dynamic && client.allow_no_pkce && <span className="meta-warning">{t('legacyNoPKCEEnabled')}</span>}
          {!client.dynamic && client.previous_secret_expires_at && <span className="meta-warning">{t('rotationActiveSummary')}</span>}
        </>} />
      <div id={cardId + '-body'} className="card-body" hidden={!expanded}>
        {expanded && <>
        {client.dynamic ? endpoints : <CardSection title={t('credentialsAndEndpoints')} caption={t('credentialsAndEndpointsCaption')}>
          {endpoints}
          <div className="meta-inline">
            <span>{t(client.allow_no_pkce ? 'legacyNoPKCEEnabled' : 'pkceS256Required')}</span>
            {client.oidc_enabled && <>
              <span>{t(client.consent_mode === 'explicit' ? 'askForConsent' : 'skipConsentFirstParty')}</span>
              {client.launch_url ? <a className="mono" href={client.launch_url} target="_blank" rel="noreferrer">
                {client.launch_url}
              </a> : <span>{t('launchURLNotSet')}</span>}
            </>}
          </div>
          {confidential && <SecretRotation object={client} kind={kind} active={active} change={changeSecret} />}
        </CardSection>}
        {!client.dynamic && client.oidc_enabled && <CardSection title={t('signInAccess')} caption={t('signInAccessCaption')}>
        <div className="form-grid-2">
          {/* Group Assignments */}
          <div className="surface-inset">
            <h3 style={{ fontSize: 'var(--text-body)' }}>
              {t('groupAssignments')}
            </h3>
            {!groupGrants?.size ? (
              <p className="field-help">
                {t('noGroupsAssigned')}
              </p>
            ) : (
              <ul className="item-list item-list-bordered">
                {[...groupGrants].map(groupId => (
                  <li
                    className="item-row item-row-compact"
                    key={groupId}
                  >
                    <span>
                      {
                        groupById.get(groupId)
                          ?.name
                      }
                    </span>
                    {project.state === 'active' && (
                      <Form
                        variant="ghost"
                        size="sm"
                        className="form-inline-action"
                        submit={t('removeGroupAccess')}
                        action={() =>
                          changeProject(
                            '/groups/' + groupId + '/grant',
                            { client_id: client.id, allow: false },
                          )
                        }
                      />
                    )}
                  </li>
                ))}
              </ul>
            )}
            {project.state === 'active' && unassignedGroups.length > 0 && (
              <Form
                variant="secondary"
                size="sm"
                submit={t('assignGroup')}
                action={fields =>
                  changeProject('/groups/' + fields.group_id + '/grant', {
                    client_id: client.id,
                    allow: true,
                  })
                }
              >
                <SelectField
                  id={'website-group-' + client.id}
                  name="group_id"
                  label={t('group')}
                  compact
                >
                  {unassignedGroups.map(group => (
                    <option key={group.id} value={group.id}>
                      {group.name}
                    </option>
                  ))}
                </SelectField>
              </Form>
            )}
          </div>

          {/* Direct Member Access */}
          <div className="surface-inset">
            <h3 style={{ fontSize: 'var(--text-body)' }}>
              {t('directMemberAccess')}
            </h3>
            {!directGrants?.size ? (
              <p className="field-help">
                {t('noDirectMemberGrants')}
              </p>
            ) : (
              <ul className="item-list item-list-bordered">
                {[...directGrants].map(userId => (
                  <li
                    className="item-row item-row-compact"
                    key={userId}
                  >
                    <span style={{ fontSize: 'var(--text-sm)' }}>
                      {
                        memberById.get(userId)
                          ?.email
                      }
                    </span>
                    {project.state === 'active' && (
                      <Form
                        variant="ghost"
                        size="sm"
                        className="form-inline-action"
                        submit={t('removeAccess')}
                        action={() =>
                          changeProject('/grant', { client_id: client.id, user_id: userId, allow: false })
                        }
                      />
                    )}
                  </li>
                ))}
              </ul>
            )}
            {project.state === 'active' && unassignedMembers.length > 0 && (
              <Form
                variant="secondary"
                size="sm"
                submit={t('assignWebsite')}
                action={fields =>
                  changeProject('/grant', {
                    ...fields,
                    client_id: client.id,
                    allow: true,
                  })
                }
              >
                <SelectField
                  id={'member-' + client.id}
                  name="user_id"
                  label={t('member')}
                  compact
                >
                  {unassignedMembers.map(member => (
                    <option key={member.id} value={member.id}>
                      {member.email}
                    </option>
                  ))}
                </SelectField>
              </Form>
            )}
          </div>
        </div>

        {/* Effective Configured Access */}
        {(details.groups.length > 0 ||
          accessByUser) && (
          <div>
            <h3
              style={{
                fontSize: 'var(--text-body)',
                color: 'var(--ink-muted)',
                marginBottom: '0.5rem',
              }}
            >
              {t('effectiveConfiguredAccess')}
            </h3>
            <div className="tag-list">
              {details.members.map(member => {
                const sources = accessByUser?.get(member.id);
                if (!sources) return null;
                const sourceText = sources
                  .map(s =>
                    s.group_id
                      ? t('group') +
                        ' ' +
                        groupById.get(s.group_id)?.name
                      : t('direct'),
                  )
                  .join(' · ');
                return (
                  <span
                    key={member.id}
                    className={`tag${member.disabled ? ' tag-danger' : ''}`}
                  >
                    {member.email} · {sourceText}
                    {member.disabled
                      ? ` · ${t('unavailableMemberDisabled')}`
                      : ''}
                  </span>
                );
              })}
            </div>
          </div>
        )}
        {websiteConnections.length > 0 && (
          <div className="surface-inset">
            <h3>{t('savedAuthorizations')}</h3>
            <ul className="item-list">
              {websiteConnections.map(connection => (
                <li className="item-row" key={connection.user_id}>
                  <div className="item-row-main">
                    <strong>{connection.member}</strong>
                    <p>{connection.scopes.join(' · ')}</p>
                  </div>
                  {active && <Form size="sm" variant="ghost-danger" submit={t('disconnect')}
                    action={() => changeProject(endpoint + '/disconnect', { id: connection.user_id, kind: 'website' })} />}
                </li>
              ))}
            </ul>
          </div>
        )}
        </CardSection>}
        {(client.dynamic || !client.oidc_enabled || resourceCount > 0 || resourceConnections.length > 0) &&
          <CardSection title={t('apiResourceAccess')} caption={client.dynamic ? undefined : t('apiResourceAccessCaption')}>
          <div className="surface-inset">
          <h3>{t('apiResources')}</h3>
          {client.resource_grants.length === 0 && <p className="field-help">{t('noResourceGrants')}</p>}
          <ul className="item-list">
            {client.resource_grants.map(grant => <li className="item-row" key={grant.resource_id}>
              <div className="item-row-main">
                <div className="item-row-title">
                  <a href={'#resource-' + grant.resource_id} onClick={event => {
                    event.preventDefault();
                    openCard({ section: 'resources', id: grant.resource_id });
                  }}>{grant.resource_name}</a>
                  {grant.allow_offline && <span className="tag">{t('offlineAllowed')}</span>}
                </div>
                <div className="tag-list">{grant.scopes.map(scope => <code key={scope}>{scope}</code>)}</div>
              </div>
            </li>)}
          </ul>
        </div>
        <div className="surface-inset">
          <h3>{t('memberConnections')}</h3>
          {resourceConnections.length === 0 && <p className="field-help">{t('noMemberConnections')}</p>}
          <ul className="item-list">
            {resourceConnections.map(connection => <li className="item-row" key={connection.id}>
              <div className="item-row-main">
                <strong>{connection.member}</strong>
                <p>{connection.resource} · {connection.scopes.join(' · ')}</p>
              </div>
              {active && <Form size="sm" variant="ghost-danger" submit={t('disconnect')}
                action={() => changeProject(endpoint + '/disconnect', { id: connection.id, kind: 'resource' })} />}
            </li>)}
          </ul>
        </div>
        </CardSection>}
        </>}
      </div>
      {expanded && lifecycle}
    </section>
  );
}

const ApplicationCard = memo(ApplicationCardContent);
const DynamicConnectorCard = memo(ApplicationCardContent);

export function ApplicationsSection({
  details, index, manualApplications, dynamicConnectors, selectedAppsTab, onTab, expandedApps,
  toggleApplication, setAppDialog, openCard, changeProject, changeSecret, revealSecret,
}: ApplicationActions & {
  details: Details;
  index: WorkspaceIndex;
  manualApplications: Application[];
  dynamicConnectors: Application[];
  selectedAppsTab: AppsTab;
  onTab: (tab: AppsTab) => void;
  expandedApps: ReadonlySet<string>;
  toggleApplication: (id: string) => void;
  setAppDialog: (dialog: ApplicationDialog) => void;
}) {
  const { t } = useI18n();
  const { project } = details;
  return (
    <div className="form-stack">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('applications')}</h1>
          <p className="page-subtitle">{t('applicationsSubtitle')}</p>
        </div>
        {project.state === 'active' && (manualApplications.length > 0 || dynamicConnectors.length > 0) && (
          <button type="button" className="btn btn-primary" onClick={() => setAppDialog({ kind: 'add' })}>
            <Icon name="plus" size={16} /> {t('addApplication')}
          </button>
        )}
      </div>
      {project.state !== 'active' && (
        <Callout tone="warning">
          {t('projectSignInIsUnavailableSavedAssignmentsAreShownBelow')}
        </Callout>
      )}
      {dynamicConnectors.length > 0 && <div className="tabs-bar" role="tablist" aria-label={t('applications')}>
        {([
          ['applications', t('applications'), manualApplications.length],
          ['connectors', t('dynamicConnectors'), dynamicConnectors.length],
        ] as const).map(([tab, label, count], index, tabs) => <button key={tab} type="button"
          id={'apps-tab-' + tab} role="tab" aria-selected={selectedAppsTab === tab} aria-controls="apps-tab-panel"
          tabIndex={selectedAppsTab === tab ? 0 : -1} className="tab-btn"
          onClick={() => { onTab(tab); }}
          onKeyDown={event => {
            if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
            event.preventDefault();
            const next = tabs[event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : 1 - index][0];
            onTab(next);
            document.getElementById('apps-tab-' + next)?.focus();
          }}>
          {label} <span className="tab-count">{count}</span>
        </button>)}
      </div>}
      <div className="form-stack" id="apps-tab-panel" role={dynamicConnectors.length ? 'tabpanel' : undefined}
        aria-labelledby={dynamicConnectors.length ? 'apps-tab-' + selectedAppsTab : undefined}>
      {selectedAppsTab === 'applications' && manualApplications.length === 0 && (
        <section className="card">
          <EmptyState icon="apps" title={t('noApplicationsToDisplay')} description={t('noApplicationsHelp')}
            action={project.state === 'active' && dynamicConnectors.length === 0 && <button type="button" className="btn btn-primary" onClick={() => setAppDialog({ kind: 'add' })}>
              <Icon name="plus" size={16} /> {t('addApplication')}
            </button>} />
        </section>
      )}
      {(selectedAppsTab === 'connectors' ? dynamicConnectors : manualApplications).map(application => {
        const Card = application.dynamic ? DynamicConnectorCard : ApplicationCard;
        return <Card key={application.id} application={application} details={details} index={index}
          expanded={expandedApps.has(application.id)} onToggle={toggleApplication} onDialog={setAppDialog}
          openCard={openCard} changeProject={changeProject} changeSecret={changeSecret} revealSecret={revealSecret} />;
      })}
      </div>
    </div>
  );
}
