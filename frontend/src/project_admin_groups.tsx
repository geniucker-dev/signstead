import { useState } from 'react';
import { useI18n } from './i18n/context';
import { EmptyState, Field, Form, Icon, SelectField } from './shared';
import type { ChangeProject, Details, WorkspaceIndex } from './project_admin_types';

export function GroupsSection({ details, index, changeProject }: {
  details: Details; index: WorkspaceIndex; changeProject: ChangeProject;
}) {
  const { t, formatPlural } = useI18n();
  const project = details.project;
  const { applicationsByGroupId, membersByGroupId, memberIdsByGroupId } = index;
  const [groupFormVersion, setGroupFormVersion] = useState(0);

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('groups')}</h1>
          <p className="page-subtitle">
            {t('organizeMembersIntoGroupsToGrantApplicationAccessCleanlyAt')}
          </p>
        </div>
      </div>

      {project.state === 'active' && (
        <section className="card">
          <div className="card-body">
            <Form
              key={groupFormVersion}
              submitIcon="plus"
              submit={t('createGroup')}
              action={async fields => {
                await changeProject('/groups', { name: fields['group-name'] });
                setGroupFormVersion(v => v + 1);
              }}
            >
              <Field
                name="group-name"
                label={t('createAGroup')}
                placeholder={t('eGEngineeringOperations')}
              />
            </Form>
          </div>
        </section>
      )}

      {!details.groups.length ? (
        <section className="card">
          <EmptyState
            icon="layers"
            title={t('noGroupsYet')}
            description={t('createAGroupAboveToAssignApplicationsToMultipleMembers')}
          />
        </section>
      ) : (
        details.groups.map(group => {
          const groupPath = '/groups/' + group.id;
          const groupMembers = membersByGroupId.get(group.id) ?? [];
          const assignedMembers = memberIdsByGroupId.get(group.id);
          const available = details.members.filter(member => !assignedMembers?.has(member.id));
          const assignedApps = applicationsByGroupId.get(group.id) ?? [];

          return (
            <section className="card" aria-label={group.name} key={group.id}>
              <div className="card-header">
                <div className="card-header-copy">
                  <div className="item-row-title">
                    <h2>{group.name}</h2>
                    <span className="tag">
                      {formatPlural(group.member_ids.length, { one: 'groupMembersOne', other: 'groupMembersOther' })}
                    </span>
                  </div>
                  {assignedApps.length > 0 && (
                    <p className="card-description">
                      {t('assignedTo')} {assignedApps.join(', ')}
                    </p>
                  )}
                </div>
                {project.state === 'active' && (
                  <details className="disclosure">
                    <summary>
                      <span>{t('rename')}</span>
                      <Icon name="chevron-down" size={16} />
                    </summary>
                    <div className="disclosure-body">
                      <Form
                        variant="secondary"
                        size="sm"
                        submit={t('renameGroup')}
                        action={fields =>
                          changeProject(groupPath + '/rename', {
                            name: fields['name-' + group.id],
                          })
                        }
                      >
                        <Field
                          key={group.name}
                          name={'name-' + group.id}
                          label={t('groupName')}
                          initial={group.name}
                        />
                      </Form>
                    </div>
                  </details>
                )}
              </div>

              <div className="card-body">
                <div>
                  <h3
                    style={{
                      fontSize: 'var(--text-body)',
                      color: 'var(--ink-muted)',
                      marginBottom: '0.5rem',
                    }}
                  >
                    {t('groupMembers')}
                  </h3>
                  {!groupMembers.length ? (
                    <p className="field-help">
                      {t('noMembersInThisGroup')}
                    </p>
                  ) : (
                    <ul className="item-list item-list-bordered">
                      {groupMembers.map(member => (
                        <li className="item-row item-row-compact" key={member.id}>
                          <span>{member.email}</span>
                          {project.state === 'active' && (
                            <Form
                              variant="ghost"
                              size="sm"
                              className="form-inline-action"
                              submit={t('removeMember')}
                              action={() =>
                                changeProject(groupPath + '/membership', {
                                  user_id: member.id,
                                  allow: false,
                                })
                              }
                            />
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {project.state === 'active' && available.length > 0 && (
                  <Form
                    variant="secondary"
                    submitIcon="plus"
                    submit={t('addMember')}
                    action={fields =>
                      changeProject(groupPath + '/membership', {
                        ...fields,
                        allow: true,
                      })
                    }
                  >
                    <SelectField
                      id={'group-member-' + group.id}
                      name="user_id"
                      label={t('addMemberToGroup')}
                    >
                      {available.map(member => (
                        <option value={member.id} key={member.id}>
                          {member.email}
                        </option>
                      ))}
                    </SelectField>
                  </Form>
                )}

                {project.state === 'active' && (
                  <details className="disclosure disclosure-danger">
                    <summary>
                      <span>{t('deleteGroup')}</span>
                      <Icon name="chevron-down" size={16} />
                    </summary>
                    <div className="disclosure-body">
                      <Form
                        variant="danger"
                        size="sm"
                        submit={t('deleteGroup')}
                        action={() => changeProject(groupPath + '/delete', {})}
                      >
                        <label className="check-row">
                          <input type="checkbox" required />
                          <span>
                            {t('deleteThisGroupRemoveItsWebsiteAssignmentsAndCancelPending')}
                          </span>
                        </label>
                      </Form>
                    </div>
                  </details>
                )}
              </div>
            </section>
          );
        })
      )}
    </>
  );
}
