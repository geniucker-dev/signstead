import { useCallback } from 'react';
import { ApplicationEditor, RemoveApplication, ResourceEditor, type ApplicationRegister, type Resource } from './applications';
import { useI18n } from './i18n/context';
import { ResourceCard } from './mcp_resource';
import type { RevealSecret, SecretChange } from './secret_rotation';
import { EmptyState, Icon } from './shared';
import type { ApplicationDialog, ChangeProject, Details, ResourceDialog, WorkspaceIndex } from './project_admin_types';

export function ResourcesSection({
  details, index, expandedResources, toggleResource, changeProject, changeSecret, revealSecret, setAppDialog, setResourceDialog,
}: {
  details: Details;
  index: WorkspaceIndex;
  expandedResources: ReadonlySet<string>;
  toggleResource: (id: string) => void;
  changeProject: ChangeProject;
  changeSecret: (body: SecretChange) => Promise<void>;
  revealSecret: RevealSecret;
  setAppDialog: (dialog: ApplicationDialog) => void;
  setResourceDialog: (dialog: ResourceDialog) => void;
}) {
  const { t } = useI18n();
  const { project } = details;
  const { applicationById, memberById, groupById } = index;
  const revokePersonalToken = useCallback((id: string) =>
    changeProject('/personal-tokens/revoke', { id }, undefined, { expectedStatus: 204 }), [changeProject]);
  const addClient = useCallback((resourceId: string) => setAppDialog({ kind: 'add', resourceId }), [setAppDialog]);
  const editClient = useCallback((id: string) => {
    const application = applicationById.get(id);
    if (application) setAppDialog({ kind: 'edit', application });
  }, [applicationById, setAppDialog]);
  const deleteClient = useCallback((id: string) => {
    const application = applicationById.get(id);
    if (application) setAppDialog({ kind: 'delete', application });
  }, [applicationById, setAppDialog]);
  const toggleClient = useCallback((id: string) => {
    const application = applicationById.get(id);
    return application ? changeProject('/applications/' + id, {
      revision: application.revision, enabled: !application.enabled,
    }, 'PATCH') : Promise.resolve();
  }, [applicationById, changeProject]);
  const editResource = useCallback((resource: Resource) => setResourceDialog({ kind: 'edit', resource }), [setResourceDialog]);
  const deleteResource = useCallback((resource: Resource) => setResourceDialog({ kind: 'delete', resource }), [setResourceDialog]);

  return (
    <div className="form-stack">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('apiResources')}</h1>
          <p className="page-subtitle">{t('apiResourcesSubtitle')}</p>
        </div>
        {project.state === 'active' && details.resources.length > 0 && (
          <button type="button" className="btn btn-primary" onClick={() => setResourceDialog({ kind: 'add' })}>
            <Icon name="plus" size={16} /> {t('addApiResource')}
          </button>
        )}
      </div>
      {details.resources.length === 0 && <section className="card">
        <EmptyState icon="plug" title={t('noApiResources')} description={t('noApiResourcesHelp')}
          action={project.state === 'active' && <button type="button" className="btn btn-primary" onClick={() => setResourceDialog({ kind: 'add' })}>
            <Icon name="plus" size={16} /> {t('addApiResource')}
          </button>} />
      </section>}
      {details.resources.map(resource =>
        <ResourceCard key={resource.id} resource={resource} issuer={project.issuer} active={project.state === 'active'}
          memberById={memberById} groupById={groupById} change={changeProject}
          revokePersonalToken={revokePersonalToken} changeSecret={changeSecret}
          reveal={revealSecret} sessionKey={details.current_session_id}
          expanded={expandedResources.has(resource.id)} onToggle={toggleResource}
          addClient={addClient} editClient={editClient} deleteClient={deleteClient} toggleClient={toggleClient}
          editResource={editResource} deleteResource={deleteResource} />)}
    </div>
  );
}

export function ApplicationResourceDialogs({
  resources, appDialog, resourceDialog, setAppDialog, setResourceDialog, createResource, changeProject, registerApplication,
}: {
  resources: Resource[];
  appDialog?: ApplicationDialog;
  resourceDialog?: ResourceDialog;
  setAppDialog: (dialog?: ApplicationDialog) => void;
  setResourceDialog: (dialog?: ResourceDialog) => void;
  createResource: () => void;
  changeProject: ChangeProject;
  registerApplication: ApplicationRegister;
}) {
  return <>
    {appDialog?.kind === 'delete' ? (
      <RemoveApplication name={appDialog.application.name} connector={appDialog.application.dynamic}
        close={() => setAppDialog(undefined)}
        remove={() => changeProject('/applications/' + appDialog.application.id, { revision: appDialog.application.revision }, 'DELETE')} />
    ) : appDialog && (
      <ApplicationEditor key={appDialog.kind === 'add' ? 'add-' + (appDialog.resourceId ?? '') : appDialog.application.id}
        application={appDialog.kind === 'edit' ? appDialog.application : undefined}
        resources={resources} resourceId={appDialog.kind === 'add' ? appDialog.resourceId : undefined}
        createResource={createResource}
        close={() => setAppDialog(undefined)} save={changeProject}
        register={registerApplication} />
    )}
    {resourceDialog?.kind === 'delete' ? (
      <RemoveApplication resource name={resourceDialog.resource.name}
        close={() => setResourceDialog(undefined)}
        remove={() => changeProject('/resources/' + resourceDialog.resource.id, { revision: resourceDialog.resource.revision }, 'DELETE')} />
    ) : resourceDialog && (
      <ResourceEditor resource={resourceDialog.kind === 'edit' ? resourceDialog.resource : undefined}
        close={() => setResourceDialog(undefined)} save={changeProject}
        register={registerApplication} />
    )}
  </>;
}
