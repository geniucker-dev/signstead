import { useRef, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import { ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { AccountAvatar, Callout, EmptyState, Form, Icon, SegmentedControl, SelectField, StatusBadge, type BadgeTone } from './shared';
import type { ChangeProject, Details, InviteStatus, Member, PrepareDelivery, WorkspaceIndex } from './project_admin_types';

function inviteTone(status: InviteStatus): BadgeTone {
  switch (status) {
    case 'accepted':
      return 'success';
    case 'pending':
      return 'warning';
    case 'revoked':
      return 'danger';
    case 'expired':
    case 'replaced':
      return 'neutral';
  }
}

export function MembersSection({ details, index, active, changeProject, deliver }: {
  details: Details;
  index: WorkspaceIndex;
  active: boolean;
  changeProject: ChangeProject;
  deliver: PrepareDelivery;
}) {
  const { t, formatDateTime } = useI18n();
  const project = details.project;
  const { activeAdminCount, groupsByMemberId, disabledEmails } = index;
  const [roleTarget, setRoleTarget] = useState<Member>();
  const [inviteFormVersion, setInviteFormVersion] = useState(0);
  const inviteRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const [recoveryFormVersions, setRecoveryFormVersions] = useState<Record<string, number>>({});
  const [membersTab, setMembersTab] = useState<'members' | 'invites'>('members');
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [inviteDays, setInviteDays] = useState<'1' | '3' | '7' | '14' | '30'>('7');
  const [memberAction, setMemberAction] = useState<{ id: string; kind: 'recover' | 'status' } | null>(
    null,
  );
  const [inviteResendId, setInviteResendId] = useState<string | null>(null);

  const prepareDelivery: PrepareDelivery = async (proj, target, action, body, groups) => {
    await deliver(proj, target, action, body, groups);
    if (action === '/invite') {
      inviteRequest.current = undefined;
      setInviteFormVersion(version => version + 1);
      setInviteModalOpen(false);
    } else if (action === '/invite/resend') {
      setInviteResendId(null);
    } else if (action === '/recover') {
      const key = proj.id + '/' + target;
      setRecoveryFormVersions(versions => ({ ...versions, [key]: (versions[key] ?? 0) + 1 }));
      setMemberAction(null);
    }
  };

  if (!active) return null;
  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>{t('membersInvites')}</h1>
          <p className="page-subtitle">
            {t('manageProjectAccountsGeneratePrivateSingleUseInvitationLinksAnd')}
          </p>
        </div>
        {project.state === 'active' && (
          <div className="page-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setInviteModalOpen(true)}
            >
              <Icon name="plus" size={16} />
              {t('inviteMembers')}
            </button>
          </div>
        )}
      </div>

      {project.state !== 'active' && (
        <Callout tone="warning">
          {t('projectSignInIsCurrentlyInactiveActivateTheProjectTo')}
        </Callout>
      )}

      <div className="tabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={membersTab === 'members'}
          onClick={() => setMembersTab('members')}
        >
          {t('members')}
          <span className="tab-count">{details.members.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={membersTab === 'invites'}
          onClick={() => setMembersTab('invites')}
        >
          {t('invitationHistory')}
          <span className="tab-count">{details.invites.length}</span>
        </button>
      </div>

      {membersTab === 'members' ? (
        <section className="card">
          {details.members.length > 0 ? (
            <ul className="item-list">
              {details.members.map(member => {
                const self = member.id === details.current_account_id;
                const lastAdmin = member.role === 'admin' && !member.disabled && activeAdminCount === 1;
                const memberGroups = groupsByMemberId.get(member.id) ?? [];
                const isRecovering =
                  memberAction?.id === member.id && memberAction.kind === 'recover';
                const isStatusEditing =
                  memberAction?.id === member.id && memberAction.kind === 'status';
                return (
                  <li
                    className="item-row"
                    key={member.id}
                    style={{ alignItems: 'flex-start' }}
                  >
                    <div className="item-row-main">
                      <div className="item-row-title">
                        <AccountAvatar />
                        <span>{member.email}</span>
                      </div>
                      <div className="item-row-meta">
                        <span>{t(member.role === 'admin' ? 'adminRole' : 'memberRole')}</span>
                        {self && <><span aria-hidden="true">·</span><span>{t('youLabel')}</span></>}
                      </div>
                      {lastAdmin && <p className="field-help">{t('lastProjectAdminHelp')}</p>}
                      {memberGroups.length > 0 && (
                        <div className="tag-list">
                          {memberGroups.map(group => (
                            <span className="tag" key={group.id}>
                              {group.name}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <StatusBadge tone={member.disabled ? 'danger' : 'success'}>
                      {t(member.disabled ? 'disabled2' : 'active2')}
                    </StatusBadge>
                    {project.state === 'active' && (
                      <div className="btn-group">
                        <button type="button" className="btn btn-secondary btn-sm" disabled={lastAdmin}
                          onClick={() => setRoleTarget(member)}>
                          {t(member.role === 'admin' ? 'changeToMember' : 'makeAdmin')}
                        </button>
                        {!self && !member.disabled && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            aria-expanded={isRecovering}
                            onClick={() =>
                              setMemberAction(
                                isRecovering
                                  ? null
                                  : { id: member.id, kind: 'recover' },
                              )
                            }
                          >
                            {t('recoverAccount')}
                          </button>
                        )}
                        <button
                          type="button"
                          className={`btn btn-sm ${
                            member.disabled ? 'btn-secondary' : 'btn-ghost-danger'
                          }`}
                          disabled={self || lastAdmin}
                          aria-expanded={isStatusEditing}
                          onClick={() =>
                            setMemberAction(
                              isStatusEditing
                                ? null
                                : { id: member.id, kind: 'status' },
                            )
                          }
                        >
                          {member.disabled
                            ? t('enableMember')
                            : t('disableMember')}
                        </button>
                      </div>
                    )}

                    {project.state === 'active' && isRecovering && !member.disabled && (
                      <div className="row-action-panel">
                        <p className="field-help">
                          {t('verifyTheMemberSIdentityBeforeGeneratingA30Minute')}
                        </p>
                        <Form
                          key={
                            recoveryFormVersions[project.id + '/' + member.email] ?? 0
                          }
                          variant="secondary"
                          size="sm"
                          submit={t('createRecoveryLink')}
                          extraActions={
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setMemberAction(null)}
                            >
                              {t('cancel')}
                            </button>
                          }
                          action={fields =>
                            prepareDelivery(project, member.email, '/recover', {
                              user: member.id,
                              revoke_passkeys: fields.revocation === 'on',
                            })
                          }
                        >
                          <label className="check-row">
                            <input type="checkbox" name="revocation" />
                            <span>
                              {t('revokeExistingPasskeysAndSessionsNow')}
                            </span>
                          </label>
                        </Form>
                      </div>
                    )}

                    {project.state === 'active' && isStatusEditing && (
                      <div className="row-action-panel">
                        <p className="field-help">
                          {member.disabled
                            ? t('restoresSignInAndExistingAssignmentsTheMemberMustSign')
                            : t('endsSignsteadSessionsPendingRequestsTiedToThisMemberAnd')}
                        </p>
                        <Form
                          key={String(member.disabled)}
                          variant={member.disabled ? 'primary' : 'danger'}
                          size="sm"
                          submit={
                            member.disabled
                              ? t('enableMember')
                              : t('disableMember')
                          }
                          extraActions={
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setMemberAction(null)}
                            >
                              {t('cancel')}
                            </button>
                          }
                          action={async () => {
                            await changeProject('/member/status', {
                              id: member.id,
                              disabled: !member.disabled,
                            });
                            setMemberAction(null);
                          }}
                        >
                          <label className="check-row">
                            <input type="checkbox" required />
                            <span>
                              {t('confirmMembershipChange')}
                            </span>
                          </label>
                        </Form>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <EmptyState
              icon="users"
              title={t('noMembersYet')}
              description={t('inviteYourselfOrTeammatesToStartSigningInOnThis')}
              action={
                project.state === 'active' ? (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => setInviteModalOpen(true)}
                  >
                    <Icon name="plus" size={16} />
                    {t('inviteYourFirstMember')}
                  </button>
                ) : undefined
              }
            />
          )}
        </section>
      ) : (
        <section className="card">
          {details.invites.length > 0 ? (
            <ul className="item-list">
              {details.invites.map(invite => {
                const statusLabels: Record<InviteStatus, string> = {
                  pending: t('pending'),
                  accepted: t('accepted'),
                  expired: t('expired'),
                  revoked: t('revoked'),
                  replaced: t('replacedOrClosed'),
                };
                const canResend =
                  project.state === 'active' &&
                  !['bootstrap', 'emergency'].includes(invite.purpose) &&
                  ['pending', 'expired', 'revoked'].includes(invite.status) &&
                  !disabledEmails.has(invite.email);
                const isResending = inviteResendId === invite.id;
                return (
                  <li
                    className="item-row"
                    key={invite.id}
                    aria-label={invite.email + ' ' + statusLabels[invite.status]}
                    style={{ alignItems: 'flex-start' }}
                  >
                    <div className="item-row-main">
                      <div className="item-row-title">
                        <span>{invite.email}</span>
                        <span className="tag">{t(invite.role === 'admin' ? 'adminRole' : 'memberRole')}</span>
                        <StatusBadge tone={inviteTone(invite.status)}>
                          {statusLabels[invite.status]}
                        </StatusBadge>
                      </div>
                      <div className="item-row-meta">
                        <span>
                          {t('expires')}{' '}
                          <time dateTime={invite.expires_at}>
                            {formatDateTime(invite.expires_at)}
                          </time>
                        </span>
                        {invite.groups.map(g => (
                          <span className="tag" key={g}>
                            {g}
                          </span>
                        ))}
                      </div>
                    </div>

                    {project.state === 'active' && (
                      <div className="btn-group">
                        {invite.status === 'pending' && !['bootstrap', 'emergency'].includes(invite.purpose) && (
                          <Form
                            variant="ghost-danger"
                            size="sm"
                            className="form-inline-action"
                            submit={t('revokeInvitation')}
                            action={() =>
                              changeProject('/invite/revoke', { id: invite.id })
                            }
                          />
                        )}
                        {canResend && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            aria-expanded={isResending}
                            onClick={() =>
                              setInviteResendId(isResending ? null : invite.id)
                            }
                          >
                            {t('replaceResend')}
                          </button>
                        )}
                      </div>
                    )}

                    {canResend && isResending && (
                      <div className="row-action-panel">
                        <Form
                          key={invite.status}
                          variant="secondary"
                          size="sm"
                          submit={t('resendInvitation')}
                          extraActions={
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setInviteResendId(null)}
                            >
                              {t('cancel')}
                            </button>
                          }
                          action={() =>
                            prepareDelivery(
                              project,
                              invite.email,
                              '/invite/resend',
                              { id: invite.id, expected_status: invite.status },
                              invite.groups,
                            )
                          }
                        >
                          <label className="check-row">
                            <input required type="checkbox" />
                            <span>{t('replaceTheOldLink')}</span>
                          </label>
                        </Form>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <EmptyState
              icon="users"
              title={t('noInvitationsYet')}
              description={t('invitationLinksYouCreateWillAppearHereWithTheirLive')}
            />
          )}
        </section>
      )}

      {/* Invite Members ModalDialog */}
      <ModalDialog
        open={inviteModalOpen}
        onClose={() => setInviteModalOpen(false)}
        title={t('inviteMembers')}
        description={t('signsteadGeneratesPrivateSingleUseLinksForYouToCopy')}
      >
        <div className="form-stack">
          <Form
            key={inviteFormVersion}
            submit={t('generateInvitationLinks')}
          extraActions={
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setInviteModalOpen(false)}
            >
              {t('cancel')}
            </button>
          }
          action={fields => {
            const groups = details.groups.filter(
              group => fields['group-' + group.id] === 'on',
            );
            const emails = fields.email
              .split(/[\n,]/)
              .map(email => email.trim().toLowerCase())
              .filter(Boolean);
            const request = {
              emails,
              group_ids: groups.map(group => group.id),
              days: Number(fields.days),
              role: fields.role,
            };
            const fingerprint = JSON.stringify([project.id, request]);
            if (inviteRequest.current?.fingerprint !== fingerprint) {
              inviteRequest.current = { fingerprint, id: crypto.randomUUID() };
            }
            return prepareDelivery(
              project,
              emails.length === 1 ? emails[0] : t('multipleRecipients'),
              '/invite',
              { ...request, request_id: inviteRequest.current.id },
              groups.map(group => group.name),
            );
          }}
        >
          <div className="field field-full">
            <div className="field-label-row">
              <Label.Root className="field-label" htmlFor="invite-emails">
                {t('memberEmailAddresses')}
              </Label.Root>
              <span className="field-optional">
                {t('upTo50OnePerLineOrCommaSeparated')}
              </span>
            </div>
            <textarea
              id="invite-emails"
              name="email"
              className="textarea"
              rows={3}
              required
              maxLength={13000}
              placeholder={details.email}
              aria-describedby="member-email-help"
            />
            <p id="member-email-help" className="field-help">
              {t('enterUpTo50EmailsOnePerLineOrSeparated')}
            </p>
          </div>

          <SelectField name="role" label={t('roleLabel')} defaultValue="member">
            <option value="member">{t('memberRole')}</option>
            <option value="admin">{t('projectAdminRole')}</option>
          </SelectField>
          <SegmentedControl
            name="days"
            label={t('linkValidity')}
            value={inviteDays}
            onChange={setInviteDays}
            options={[
              { value: '1', label: t('duration1Day') },
              { value: '3', label: t('duration3Days') },
              { value: '7', label: t('duration7Days') },
              { value: '14', label: t('duration14Days') },
              { value: '30', label: t('duration30Days') },
            ]}
          />

          {details.groups.length > 0 && (
            <div className="field field-full">
              <span className="field-label">
                {t('initialGroups')}{' '}
                <span className="field-optional">({t('optional')})</span>
              </span>
              <div className="chip-row">
                {details.groups.map(group => (
                  <label className="check-row check-pill" key={group.id}>
                    <input type="checkbox" name={'group-' + group.id} />
                    <span>{group.name}</span>
                  </label>
                ))}
              </div>
              </div>
            )}
          </Form>
        </div>
      </ModalDialog>
    <ModalDialog open={Boolean(roleTarget)} onClose={() => setRoleTarget(undefined)}
      title={t(roleTarget?.role === 'admin' ? 'changeToMember' : 'makeAdmin')}>
      {roleTarget && <>
        <p>{roleTarget.email}</p>
        {roleTarget.id === details.current_account_id && <Callout tone="warning">{t('selfDemotionWarning')}</Callout>}
        <Form
          submit={t(roleTarget.role === 'admin' ? 'changeToMember' : 'makeAdmin')}
          extraActions={
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setRoleTarget(undefined)}
            >
              {t('cancel')}
            </button>
          }
          action={async () => {
            await changeProject('/member/role', {
              id: roleTarget.id, role: roleTarget.role === 'admin' ? 'member' : 'admin', expected_role: roleTarget.role,
            });
            setRoleTarget(undefined);
            if (roleTarget.id === details.current_account_id) location.assign('/account');
          }}
        />
      </>}
    </ModalDialog>
    </>
  );
}
