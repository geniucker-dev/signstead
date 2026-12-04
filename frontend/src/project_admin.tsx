import { cardFromHash, currentAppsTab, retainCards, toggleCard, type AppsTab, type CardTarget } from './card_navigation';
import { ModalDialog } from './dialog';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useI18n } from './i18n/context';
import { StepUpReauthDialog } from './reauth';
import * as Label from '@radix-ui/react-label';
import { AuditPanel } from './audit';
import { SecretField, SecretRotation, type RevealSecret, type SecretChange } from './secret_rotation';
import { applySecretChangeToDetails, type SecretChangeResult } from './secret_field_state';
import { ResourceCard } from './mcp_resource';
import { ApplicationEditor, ApplicationHeader, CardSection, ClientEndpoints, RemoveApplication, ResourceEditor, type Application, type ApplicationRegister, type Resource } from './applications';
import { ReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './console_delivery';
import {
  AccountAvatar,
  api,
  ApiError,
  type BadgeTone,
  Callout,
  CopyValueField,
  EmptyState,
  Field,
  Form,
  Icon,
  type IconName,

  SegmentedControl,
  shouldRefreshAfterWrite,
  ReauthCancelledError,
  useStepUpReauth,
  SelectField,
  StatusBadge,
  Topbar,

} from './shared';

type Project = { id: string; name: string; host: string; issuer: string; state: 'active' | 'draft' | 'suspended' | 'retired' };
type Role = 'member' | 'admin';
type Member = { id: string; email: string; role: Role; disabled: boolean };
type InviteStatus = 'pending' | 'accepted' | 'expired' | 'revoked' | 'replaced';
type Invitation = { id: string; email: string; status: InviteStatus; role: Role; purpose: string; groups: string[]; expires_at: string };
type InviteLink = { email: string; url: string; expires_at: string };
type Grant = { client_id: string; user_id: string };
type Group = { id: string; name: string; member_ids: string[] };
type GroupGrant = { client_id: string; group_id: string };
type AccessSource = Grant & { group_id: string | null };
export type Details = DeliverySession & {
  current_account_id: string;
  applications: Application[];
  clients: Application[];
  resources: Resource[];
  project: Project;
  members: Member[];
  invites: Invitation[];
  grants: Grant[];
  groups: Group[];
  group_grants: GroupGrant[];
  access: AccessSource[];
  events: { actor: string | null; action: string; target: string; at: string }[];
};
type Credential =
  | { links: InviteLink[] }
  | { url: string; recovery?: boolean; revoke_passkeys?: boolean };
type PendingDelivery = {
  attempt: DeliveryAttempt;
  session: DeliverySession;
  project: Project;
  target: string;
  credential?: Credential;
  groups?: string[];
};
type Section = 'overview' | 'members' | 'groups' | 'applications' | 'resources' | 'audit';

const base = '/api/project';
const path = base + '/admin';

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

export default function ProjectAdmin({ initialWorkspace }: { initialWorkspace?: Promise<Details> }) {
  const { t, formatDateTime, formatError, formatPlural } = useI18n();
  const [details, setDetails] = useState<Details>();
  const [error, setError] = useState<unknown>();
  const [accessLost, setAccessLost] = useState(false);
  const [section, setSection] = useState<Section>('overview');
  const [menuOpen, setMenuOpen] = useState(false);
  const reauth = useStepUpReauth(details?.current_session_id);
  const [delivery, setDelivery] = useState<PendingDelivery>();
  const deliveryInProgress = useRef<DeliveryAttempt | undefined>(undefined);
  const deliverySequence = useRef(0);
  const workspaceVersion = useRef(0);
  const loadedSession = useRef<string | undefined>(undefined);
  const [roleTarget, setRoleTarget] = useState<Member>();
  const [inviteFormVersion, setInviteFormVersion] = useState(0);
  const inviteRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const [recoveryFormVersions, setRecoveryFormVersions] = useState<Record<string, number>>({});
  const [groupFormVersion, setGroupFormVersion] = useState(0);
  const [membersTab, setMembersTab] = useState<'members' | 'invites'>('members');
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [inviteDays, setInviteDays] = useState<'1' | '3' | '7' | '14' | '30'>('7');
  const [memberAction, setMemberAction] = useState<{ id: string; kind: 'recover' | 'status' } | null>(
    null,
  );
  const [inviteResendId, setInviteResendId] = useState<string | null>(null);
  const [appDialog, setAppDialog] = useState<{ kind: 'add'; resourceId?: string } | { kind: 'edit' | 'delete'; application: Application }>();
  const [resourceDialog, setResourceDialog] = useState<{ kind: 'add' } | { kind: 'edit' | 'delete'; resource: Resource }>();
  const [expandedApps, setExpandedApps] = useState(() => new Set<string>());
  const [expandedResources, setExpandedResources] = useState(() => new Set<string>());
  const [appsTab, setAppsTab] = useState<AppsTab>('applications');
  const [focusTarget, setFocusTarget] = useState<CardTarget>();
  const manualApplications = details?.applications.filter(application => !application.dynamic) ?? [];
  const dynamicConnectors = details?.applications.filter(application => application.dynamic) ?? [];
  const selectedAppsTab = currentAppsTab(appsTab, dynamicConnectors.length);

  function resetCards() {
    setExpandedApps(new Set());
    setExpandedResources(new Set());
    setAppsTab('applications');
    setFocusTarget(undefined);
  }

  function openCard(target: CardTarget, tab?: AppsTab) {
    const setExpanded = target.section === 'applications' ? setExpandedApps : setExpandedResources;
    setExpanded(cards => new Set(cards).add(target.id));
    if (tab) setAppsTab(tab);
    setSection(target.section);
    setFocusTarget(target);
  }

  function navigate(next: Section) {
    setFocusTarget(undefined);
    setSection(next);
    setMenuOpen(false);
  }

  useEffect(() => {
    if (section !== focusTarget?.section || appDialog || resourceDialog) return;
    const prefix = section === 'resources' ? 'resource-' : 'application-';
    const card = document.getElementById(prefix + focusTarget.id);
    if (!card) return;
    // Radix restores focus after the editor closes. Move focus after that cleanup.
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => {
        card.focus({ preventScroll: true });
        card.scrollIntoView({ block: 'start' });
        setFocusTarget(undefined);
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [section, focusTarget, details, selectedAppsTab, appDialog, resourceDialog]);

  const project = details?.project;
  const projectId = useRef(project?.id);
  projectId.current = project?.id;
  useEffect(() => {
    reauth.cancel();
  }, [project?.id, reauth.cancel]);
  useEffect(resetCards, [project?.id]);
  useEffect(() => {
    if (!details) return;
    setExpandedApps(cards => retainCards(cards, details.applications));
    setExpandedResources(cards => retainCards(cards, details.resources));
  }, [details]);
  useEffect(() => {
    if (!dynamicConnectors.length) setAppsTab('applications');
  }, [dynamicConnectors.length]);

  const latestDetails = useRef(details);
  latestDetails.current = details;
  useEffect(() => {
    if (!project?.id) return;
    function followHash() {
      const target = cardFromHash(location.hash);
      if (!target) return;
      if (target.section === 'resources') {
        if (latestDetails.current?.resources.some(resource => resource.id === target.id)) openCard(target);
      } else {
        const app = latestDetails.current?.applications.find(application => application.id === target.id);
        if (app) openCard(target, app.dynamic ? 'connectors' : 'applications');
      }
    }
    followHash();
    window.addEventListener('hashchange', followHash);
    return () => window.removeEventListener('hashchange', followHash);
  }, [project?.id]);

  const listing = details;
  const credential = delivery?.credential;
  const {
    memberById, groupById, groupsByMemberId, membersByGroupId, memberIdsByGroupId, disabledEmails,
    applicationById, applicationsByGroupId, directGrantsByClient, groupGrantsByClient, accessByClientUser, activeAdminCount,
  } = useMemo(() => {
    const memberById = new Map<string, Member>();
    const groupById = new Map<string, Group>();
    const groupsByMemberId = new Map<string, Group[]>();
    const membersByGroupId = new Map<string, Member[]>();
    const memberIdsByGroupId = new Map<string, Set<string>>();
    const disabledEmails = new Set<string>();
    const applicationById = new Map<string, Application>();
    const applicationsByGroupId = new Map<string, string[]>();
    const directGrantsByClient = new Map<string, Set<string>>();
    const groupGrantsByClient = new Map<string, Set<string>>();
    const accessByClientUser = new Map<string, Map<string, AccessSource[]>>();
    let activeAdminCount = 0;

    for (const group of details?.groups ?? []) {
      groupById.set(group.id, group);
      memberIdsByGroupId.set(group.id, new Set(group.member_ids));
      membersByGroupId.set(group.id, []);
      applicationsByGroupId.set(group.id, []);
      for (const id of group.member_ids) {
        const groups = groupsByMemberId.get(id);
        if (groups) groups.push(group);
        else groupsByMemberId.set(id, [group]);
      }
    }
    for (const member of details?.members ?? []) {
      memberById.set(member.id, member);
      if (member.disabled) disabledEmails.add(member.email);
      else if (member.role === 'admin') activeAdminCount++;
      for (const group of groupsByMemberId.get(member.id) ?? []) membersByGroupId.get(group.id)?.push(member);
    }
    for (const application of details?.applications ?? []) applicationById.set(application.id, application);
    for (const { client_id, user_id } of details?.grants ?? []) {
      const users = directGrantsByClient.get(client_id);
      if (users) users.add(user_id);
      else directGrantsByClient.set(client_id, new Set([user_id]));
    }
    for (const { client_id, group_id } of details?.group_grants ?? []) {
      const groups = groupGrantsByClient.get(client_id);
      if (groups) groups.add(group_id);
      else groupGrantsByClient.set(client_id, new Set([group_id]));
    }
    for (const application of details?.clients ?? []) {
      for (const id of groupGrantsByClient.get(application.id) ?? []) applicationsByGroupId.get(id)?.push(application.name);
    }
    for (const source of details?.access ?? []) {
      let users = accessByClientUser.get(source.client_id);
      if (!users) {
        users = new Map();
        accessByClientUser.set(source.client_id, users);
      }
      const sources = users.get(source.user_id);
      if (sources) sources.push(source);
      else users.set(source.user_id, [source]);
    }
    return {
      memberById, groupById, groupsByMemberId, membersByGroupId, memberIdsByGroupId, disabledEmails,
      applicationById, applicationsByGroupId, directGrantsByClient, groupGrantsByClient, accessByClientUser, activeAdminCount,
    };
  }, [details]);

  function loseAccess() {
    workspaceVersion.current++;
    reauth.cancel();
    loadedSession.current = undefined;
    deliveryInProgress.current?.close();
    resetCards();
    setDetails(undefined);
    setAccessLost(true);
  }

  async function load(notice?: ApiError, initial?: Promise<Details>) {
    const version = ++workspaceVersion.current;
    const isCurrent = () => version === workspaceVersion.current;
    try {
      const result = await (initial ?? api<Details>(path + '/workspace', undefined, { isCurrent }));
      if (!isCurrent()) return;
      if (loadedSession.current && loadedSession.current !== result.current_session_id) {
        loseAccess();
        return;
      }
      loadedSession.current = result.current_session_id;
      setDetails(result);
      setError(notice);
    } catch (err) {
      if (!isCurrent()) return;
      if (err instanceof ApiError && [401, 403].includes(err.status)) {
        if (loadedSession.current) loseAccess();
        else location.replace(err.status === 401 ? '/login?next=/admin' : '/account');
      } else setError(err);
    }
  }

  useEffect(() => {
    const auth = (event: Event) => {
      const { base: scope, code } = (event as CustomEvent<{ base: string; code: string }>).detail;
      if (scope !== base) return;
      if (loadedSession.current && (code === 'authentication_required' || code === 'access_denied')) loseAccess();
    };
    let lastFocus = -Infinity;
    let pending: Promise<void> | undefined;
    const refresh = () => {
      if (!loadedSession.current || document.hidden || pending || performance.now() - lastFocus < 150) return;
      lastFocus = performance.now();
      const request = load();
      pending = request;
      void request.finally(() => { if (pending === request) pending = undefined; });
    };
    const resetFocus = () => { lastFocus = -Infinity; pending = undefined; };
    window.addEventListener('signstead-auth', auth);
    window.addEventListener('focus', refresh);
    window.addEventListener('blur', resetFocus);
    void load(undefined, initialWorkspace);
    return () => {
      workspaceVersion.current++;
      window.removeEventListener('signstead-auth', auth);
      window.removeEventListener('focus', refresh);
      window.removeEventListener('blur', resetFocus);
    };
  }, [initialWorkspace]);

  function closeDelivery() {
    deliveryInProgress.current = undefined;
    setDelivery(undefined);
  }

  function loseDelivery(err: unknown) {
    closeDelivery();
    setError(err);
    void load();
  }

  async function changeProject<T = void>(action: string, body: unknown, method?: 'PATCH' | 'DELETE',
    options?: { expectedStatus?: number; onSuccess?: (result: T) => void },
  ): Promise<T> {
    const targetPath = path + action;
    const payload = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
    try {
      const result = await reauth.withReauth(
        ({ sessionId, isCurrent }) => api<T>(targetPath, payload, {
          method, expectedStatus: options?.expectedStatus, deliverySession: sessionId, isCurrent,
        }),
        { sessionId: details?.current_session_id, isValid: () =>
          loadedSession.current === details?.current_session_id && projectId.current === project?.id },
      );
      options?.onSuccess?.(result);
      // A self-demotion invalidates this session and navigates to the account page.
      if (!(action === '/member/role' && (body as { id: string }).id === details?.current_account_id)) {
        void load();
      }
      return result;
    } catch (err) {
      if (err instanceof ApiError && ['secret_rotation_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      } else if (shouldRefreshAfterWrite(err)) void load();
      throw err;
    }
  }

  async function prepareDelivery(
    proj: Project, target: string,
    action: '/invite' | '/invite/resend' | '/recover',
    body: unknown, groups?: string[],
  ) {
    if (!details) throw new ApiError(401, 'authentication_required');
    const targetPath = path + action;
    const payload = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
    const session = { email: details.email, current_session_id: details.current_session_id };
    let discarded = false;
    try {
      await reauth.withReauth(async ({ sessionId, isCurrent }) => {
        if (deliveryInProgress.current) throw new ApiError(409, 'security_session_changed');
        const attempt: DeliveryAttempt = {
          id: ++deliverySequence.current,
          isCurrent: () => deliveryInProgress.current?.id === attempt.id,
          close: () => { if (attempt.isCurrent()) closeDelivery(); },
        };
        deliveryInProgress.current = attempt;
        const pending = { project: proj, target, groups, session, attempt };
        setDelivery(pending);
        try {
          const cred = await api<Credential>(targetPath, payload, {
            deliverySession: sessionId, isCurrent: () => attempt.isCurrent() && isCurrent(),
          });
          if (!attempt.isCurrent()) throw new ReauthCancelledError();
          if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
          setDelivery({ ...pending, credential: cred });
        } catch (err) {
          if (!attempt.isCurrent()) {
            discarded = true;
            throw new ReauthCancelledError();
          }
          closeDelivery();
          throw err;
        }
      }, { sessionId: session.current_session_id, isValid: () =>
        !discarded && loadedSession.current === session.current_session_id && projectId.current === proj.id });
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
      void load();
    } catch (err) {
      if (err instanceof ApiError && ['invite_status_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      } else if (shouldRefreshAfterWrite(err)) {
        void load();
      }
      throw err;
    }
  }

  const currentSection = useRef(section);
  currentSection.current = section;
  const registerApplication: ApplicationRegister = async (_name, action, body) => {
    const { id } = await changeProject<{ id: string }>(action, body);
    if (action === '/resources') {
      openCard({ section: 'resources', id });
    } else if (currentSection.current === 'applications') {
      openCard({ section: 'applications', id }, 'applications');
    } else {
      setExpandedApps(cards => new Set(cards).add(id));
    }
  };

  async function changeSecret(_name: string, body: SecretChange) {
    await changeProject<SecretChangeResult | undefined>('/secrets', body, undefined, {
      expectedStatus: body.operation === 'revoke_previous' ? 204 : undefined,
      onSuccess: result => setDetails(current => current && ({
        ...current, ...applySecretChangeToDetails(current, body, result),
      })),
    });
  }

  const revealSecret: RevealSecret = async (body, isFieldCurrent) => {
    try {
      const result = await reauth.withReauth(
        ({ sessionId, isCurrent }) => api<{ secret: string }>(path + '/secrets/reveal', body, {
          deliverySession: sessionId, isCurrent,
        }),
        { sessionId: details?.current_session_id, isValid: () => isFieldCurrent() &&
          loadedSession.current === details?.current_session_id && projectId.current === project?.id },
      );
      return result.secret;
    } catch (err) {
      if (isFieldCurrent() && err instanceof ApiError && ['secret_rotation_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      }
      throw err;
    }
  };

  const navigation: { key: Section; label: string; icon: IconName }[] = [
    { key: 'overview', label: t('overview'), icon: 'folder' },
    { key: 'applications', label: t('applications'), icon: 'apps' },
    { key: 'resources', label: t('apiResources'), icon: 'plug' },
    { key: 'members', label: t('membersInvites'), icon: 'users' },
    { key: 'groups', label: t('groups'), icon: 'layers' },
    { key: 'audit', label: t('auditLog'), icon: 'audit' },
  ];

  if (accessLost || !details || !project) {
    return <>
      <Topbar homeHref="/account" />
      <main className="portal-stage">
        {accessLost ? (
          <Callout tone="warning" title={t('projectAdminAccessChanged')}>
            <p>{t('projectAdminAccessChangedHelp')}</p>
            <a className="btn btn-secondary btn-sm" href="/account">{t('myApps')}</a>
          </Callout>
        ) : error ? <Callout tone="danger" role="alert">{formatError(error)}</Callout>
          : <p role="status">{t('loading')}</p>}
      </main>
    </>;
  }

  return (
    <>
      <Topbar projectName={project.name} homeHref="/account" email={details.email}
        mobileMenuOpen={menuOpen} onToggleMobileMenu={() => setMenuOpen(!menuOpen)} />
      <div className="workspace">
        {menuOpen && <div className="sidebar-backdrop" aria-hidden="true" onClick={() => setMenuOpen(false)} />}
        <aside className={`sidebar${menuOpen ? ' is-open' : ''}`}>
          <nav className="sidebar-nav" aria-label={t('projectAdminRole')}>
            <div className="nav-section">
              <a className="nav-item" href="/account">← {t('backToMyApps')}</a>
              {navigation.map(item => (
                <button key={item.key} type="button" className="nav-item" aria-current={section === item.key ? 'page' : undefined}
                  onClick={() => navigate(item.key)}>
                  <Icon name={item.icon} /> <span>{item.label}</span>
                </button>
              ))}
              <a className="nav-item" href="/account/security?from=admin"><Icon name="lock" /> <span>{t('accountSecurity')}</span></a>
            </div>
          </nav>
        </aside>
        <main className="workspace-main">
          {Boolean(error) && <Callout tone="danger" role="alert">{formatError(error)}</Callout>}
          {section === 'overview' && <>
            <header className="page-header"><div className="page-header-copy"><h1>{project.name}</h1></div></header>
            <div className="project-stat-grid">
              {([
                ['applications', t('applications'), manualApplications.length],
                ['resources', t('apiResources'), details.resources.length],
                ['members', t('members'), details.members.length],
                ['groups', t('groups'), details.groups.length],
              ] as const).map(([key, label, count]) => (
                <button type="button" className="stat-card stat-link" key={key} onClick={() => navigate(key)}>
                  <span className="stat-label">{label}</span><strong className="stat-value">{count}</strong>
                  {key === 'applications' && dynamicConnectors.length > 0 && <span className="stat-sub">
                    {formatPlural(dynamicConnectors.length, { one: 'overviewDynamicConnectorsOne', other: 'overviewDynamicConnectorsOther' })}
                  </span>}
                </button>
              ))}
              <div className="stat-card"><span className="stat-label">{t('projectAdminDirectory')}</span><strong className="stat-value">{activeAdminCount}</strong></div>
            </div>
            <section className="card"><div className="card-body">
              <CopyValueField label={t('issuerURL')} value={project.issuer} />
              <CopyValueField label={t('oidcDiscoveryURL2')} value={project.issuer + '/.well-known/openid-configuration'} />
              <details className="disclosure">
                <summary>{t('renameProject')} <Icon name="chevron-down" /></summary>
                <div className="disclosure-body">
                  <Form submit={t('saveChanges')} action={fields => changeProject('/rename', { name: fields.name })}>
                    <Field name="name" label={t('projectName')} initial={project.name} />
                  </Form>
                </div>
              </details>
            </div></section>
          </>}
          {/* ---------- MEMBERS & INVITES ---------- */}
          {section === 'members' && (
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
            </>
          )}

          {/* ---------- GROUPS ---------- */}
          {section === 'groups' && (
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
          )}

          {section === 'applications' && (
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
                  onClick={() => { setAppsTab(tab); setFocusTarget(undefined); }}
                  onKeyDown={event => {
                    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
                    event.preventDefault();
                    const next = tabs[event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : 1 - index][0];
                    setAppsTab(next);
                    setFocusTarget(undefined);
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
                const active = project.state === 'active';
                const endpoint = `/applications/${application.id}`;
                const lifecycle = active && (
                  <div className="card-footer card-lifecycle-footer">
                    <Form size="sm" variant={application.enabled ? 'ghost-danger' : 'secondary'}
                      className="form-inline-action"
                      submit={application.enabled ? t('disable') : t('enable')}
                      action={() => changeProject(endpoint, { revision: application.revision, enabled: !application.enabled }, 'PATCH')} />
                    <button type="button" className="btn btn-ghost-danger btn-sm" onClick={() => setAppDialog({ kind: 'delete', application })}>
                      {t(application.dynamic ? 'deleteConnector' : 'deleteApplication')}
                    </button>
                  </div>
                );
                const client = application;
                const websiteConnections = client.connections.filter(connection => connection.kind === 'website');
                const resourceConnections = client.connections.filter(connection => connection.kind === 'resource');
                const directGrants = directGrantsByClient.get(client.id);
                const groupGrants = groupGrantsByClient.get(client.id);
                const accessByUser = accessByClientUser.get(client.id);
                const unassignedGroups = details.groups.filter(group => !groupGrants?.has(group.id));
                const unassignedMembers = details.members.filter(member => !directGrants?.has(member.id));
                const expanded = expandedApps.has(client.id);
                const cardId = 'application-' + client.id;
                const kind = client.oidc_enabled ? 'website' : 'mcp-client';
                const confidential = !client.dynamic && client.client_type === 'confidential_web';
                const resourceCount = client.resource_grants.length;
                const callback = client.redirect_uris[0];
                let callbackHost = callback;
                if (callback) {
                  try { callbackHost = new URL(callback).host || callback; } catch { /* Legacy URI */ }
                }
                const endpoints = <ClientEndpoints id={client.id} issuer={client.dynamic ? null : project.issuer}
                  redirectUris={client.redirect_uris} apiClient={!client.oidc_enabled}
                  secretSlot={confidential && <SecretField label={t(client.oidc_enabled ? 'clientSecret' : 'mcpClientSecret')}
                    object={client} kind={kind} active={active} sessionKey={details.current_session_id} reveal={revealSecret} />} />;
                return (
                  <section className={`card card-collapsible${expanded ? ' is-expanded' : ''}`} key={client.id}
                    id={cardId} tabIndex={-1} aria-label={client.name}>
                    <ApplicationHeader name={client.name} enabled={client.enabled} cardId={cardId} expanded={expanded}
                      onToggle={() => setExpandedApps(cards => toggleCard(cards, client.id))}
                      copyValue={client.id} copyLabel={t('copyID')}
                      actions={active && <button type="button" className="btn btn-secondary btn-sm"
                        onClick={() => setAppDialog({ kind: 'edit', application })}>{t('edit')}</button>}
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
                          {formatPlural(new Set(resourceConnections.map(connection => connection.user_id)).size,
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
              })}
              </div>
            </div>
          )}

          {section === 'resources' && (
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
              {details.resources.map(resource => {
                const active = project.state === 'active';
                return <ResourceCard key={resource.id} resource={resource} issuer={project.issuer} active={active}
                  memberById={memberById} groupById={groupById} change={changeProject}
                  revokePersonalToken={id => changeProject('/personal-tokens/revoke', { id }, undefined, { expectedStatus: 204 })}
                  changeSecret={changeSecret} reveal={revealSecret} sessionKey={details.current_session_id}
                  expanded={expandedResources.has(resource.id)}
                  onToggle={() => setExpandedResources(cards => toggleCard(cards, resource.id))}
                  toggleClient={id => {
                    const application = applicationById.get(id);
                    return application ? changeProject('/applications/' + id, {
                      revision: application.revision, enabled: !application.enabled,
                    }, 'PATCH') : Promise.resolve();
                  }}
                  deleteClient={id => {
                    const application = applicationById.get(id);
                    if (application) setAppDialog({ kind: 'delete', application });
                  }}
                  addClient={() => setAppDialog({ kind: 'add', resourceId: resource.id })}
                  editClient={id => {
                    const application = applicationById.get(id);
                    if (application) setAppDialog({ kind: 'edit', application });
                  }}
                  actions={active &&
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setResourceDialog({ kind: 'edit', resource })}>
                      {t('edit')}
                    </button>}
                  lifecycle={active && <div className="card-footer card-lifecycle-footer">
                    <Form size="sm" variant={resource.enabled ? 'ghost-danger' : 'secondary'} className="form-inline-action"
                      submit={resource.enabled ? t('disable') : t('enable')}
                      action={() => changeProject('/resources/' + resource.id, { revision: resource.revision, enabled: !resource.enabled }, 'PATCH')} />
                    <button type="button" className="btn btn-ghost-danger btn-sm" onClick={() => setResourceDialog({ kind: 'delete', resource })}>
                      {t('deleteApiResource')}
                    </button>
                  </div>} />;
              })}
            </div>
          )}

          {appDialog?.kind === 'delete' ? (
            <RemoveApplication name={appDialog.application.name} connector={appDialog.application.dynamic}
              close={() => setAppDialog(undefined)}
              remove={() => changeProject('/applications/' + appDialog.application.id, { revision: appDialog.application.revision }, 'DELETE')} />
          ) : appDialog && (
            <ApplicationEditor key={appDialog.kind === 'add' ? 'add-' + (appDialog.resourceId ?? '') : appDialog.application.id}
              application={appDialog.kind === 'edit' ? appDialog.application : undefined}
              resources={details.resources} resourceId={appDialog.kind === 'add' ? appDialog.resourceId : undefined}
              createResource={() => {
                setAppDialog(undefined);
                setSection('resources');
                setResourceDialog({ kind: 'add' });
              }}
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

          {/* ---------- AUDIT LOG ---------- */}
          {section === 'audit' && (
            <>
              <div className="page-header">
                <div className="page-header-copy">
                  <h1>{t('auditLog')}</h1>
                  <p className="page-subtitle">
                    {t('filterSecuritySensitiveProjectEventsByPrefixOutcomeUTCRange')}
                  </p>
                </div>
              </div>
              <AuditPanel key={project.id} path={path + '/audit'} />
            </>
          )}

        </main>
      </div>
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
      {/* ======================== REVIEWED ONE-TIME DELIVERY MODAL ======================== */}
      {listing &&
        delivery?.session.current_session_id === listing.current_session_id &&
        project?.state === 'active' &&
        project.id === delivery.project.id && (
          <ReviewedDelivery
            key={delivery.attempt.id}
            path={path + '/delivery-status'}
            session={delivery.session}
            attempt={delivery.attempt}
            issued={Boolean(credential)}
            requiresActive
            title={credential && 'url' in credential && credential.recovery
              ? t('memberPasswordRecovery') : t('memberInvitation')}
            close={delivery.attempt.close}
            lose={loseDelivery}
          >
            {credential && (
              <>
                <div className="surface-inset">
                  <div className="kv-grid">
                    <div className="kv-item">
                      <span className="kv-label">{t('project')}</span>
                      <strong className="kv-value">{delivery.project.name}</strong>
                    </div>
                    <div className="kv-item">
                      <span className="kv-label">{t('loginDomain')}</span>
                      <span className="kv-value mono" style={{ fontSize: 'var(--text-sm)' }}>
                        {delivery.project.host}
                      </span>
                    </div>
                    <div className="kv-item" style={{ gridColumn: '1 / -1' }}>
                      <span className="kv-label">{t('recipient')}</span>
                      <strong className="kv-value">{delivery.target}</strong>
                    </div>
                    {'url' in credential && credential.recovery && (
                      <div className="kv-item">
                        <span className="kv-label">{t('recoveryMode')}</span>
                        <span className="kv-value">
                          {credential.revoke_passkeys
                            ? t('existingPasskeysAndSessionsWereRevokedImmediately')
                            : t('existingPasskeysWereKeptSessionsWillEndWhenThePassword')}
                        </span>
                      </div>
                    )}
                    {delivery.groups && delivery.groups.length > 0 && (
                      <div className="kv-item">
                        <span className="kv-label">{t('initialGroups')}</span>
                        <div className="tag-list">
                          {delivery.groups.map(g => (
                            <span className="tag" key={g}>
                              {g}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {'links' in credential ? (
                  <div className="form-stack">
                    <p className="field-help">
                      {t('sendEachSingleUseLinkPrivatelyToItsIntendedRecipient')}
                    </p>
                    {credential.links.map(link => (
                      <CopyValueField
                        key={link.email}
                        label={
                          credential.links.length === 1
                            ? t('invitationLink')
                            : `${t('invitationLinkFor')} ${link.email}`
                        }
                        value={link.url}
                        help={`${t('expires')} ${formatDateTime(link.expires_at)}`}
                      />
                    ))}
                  </div>
                ) : (
                  <CopyValueField
                    label={
                      credential.recovery
                        ? t('recoveryLink')
                        : t('invitationLink')
                    }
                    value={credential.url}
                    help={
                      credential.recovery
                        ? t('sendThisSingleUseLinkPrivatelyItExpiresIn30')
                        : t('sendThisSingleUseLinkPrivatelyItExpiresInSeven')
                    }
                  />
                )}
              </>
            )}
          </ReviewedDelivery>
        )}
      <StepUpReauthDialog key={reauth.generation} open={reauth.open} base={base} sessionId={reauth.sessionId}
        canSubmit={() => reauth.isActive(reauth.generation)}
        onDone={() => reauth.complete(reauth.generation)} onCancel={() => reauth.cancel(reauth.generation)} />
    </>
  );
}
