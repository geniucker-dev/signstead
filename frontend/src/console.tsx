import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import * as Label from '@radix-ui/react-label';
import { AuditPanel } from './audit';
import { SecretRotation, type SecretChange, type SecretState } from './secret_rotation';
import { McpAdmin, type McpConfiguration, type McpRegistration } from './mcp';
import { AccountSecurity, ConfirmPasskey, hasPasskeySupport, PasskeyLogin } from './passkeys';
import { DomainPanel, type DomainProject, type DomainRecord } from './console_domains';
import { ReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './console_delivery';
import { Administrators, AdministratorLink } from './console_administrators';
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
  init,
  message,
  ModalDialog,
  PasswordField,
  SegmentedControl,
  SelectField,
  SingleLoginDomainField,
  StatusBadge,
  Topbar,
  useLanguage,
  useLinkToken,
} from './shared';

type Project = DomainProject;
type Member = { id: string; email: string; disabled: boolean };
type InviteStatus = 'pending' | 'accepted' | 'expired' | 'revoked' | 'replaced';
type Invitation = { id: string; email: string; status: InviteStatus; groups: string[]; expires_at: string };
type InviteLink = { email: string; url: string; expires_at: string };
type Client = SecretState & {
  redirect_uri: string;
  login_uri: string;
  token_auth_method: string;
  allow_no_pkce: boolean;
};
type Grant = { client_id: string; user_id: string };
type Group = { id: string; name: string; member_ids: string[] };
type GroupGrant = { client_id: string; group_id: string };
type AccessSource = Grant & { group_id: string | null };
type Details = {
  mcp: McpConfiguration;
  domain_record?: DomainRecord | null;
  project: Project;
  members: Member[];
  invites: Invitation[];
  clients: Client[];
  grants: Grant[];
  groups: Group[];
  group_grants: GroupGrant[];
  access: AccessSource[];
  events: { actor: string | null; action: string; target: string; at: string }[];
};
type Listing = DeliverySession & { projects: Project[]; hosts: string[]; instance_admin: boolean };
type Credential =
  | { links: InviteLink[] }
  | { url: string; recovery?: boolean; revoke_passkeys?: boolean }
  | {
      id: string;
      secret: string;
      kind?: 'website' | 'mcp-resource' | 'mcp-client';
      token_endpoint_auth_method?: string;
      previous_secret_expires_at?: string;
    };
type PendingDelivery = {
  attempt: DeliveryAttempt;
  session: DeliverySession;
  project: Project;
  target: string;
  credential?: Credential;
  groups?: string[];
};
type Section = 'overview' | 'members' | 'groups' | 'websites' | 'mcp' | 'audit';

const instanceEventsPage = location.pathname === '/console/events';
const securityPage = location.pathname === '/console/security';
const claimPage = location.pathname.endsWith('/claim');
const base = '/api/console';

function stateTone(state: Project['state']): BadgeTone {
  switch (state) {
    case 'active':
      return 'success';
    case 'draft':
    case 'suspended':
      return 'warning';
    case 'retired':
      return 'neutral';
  }
}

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

function Console() {
  const { lang, setLang, t, zh } = useLanguage();
  const claimToken = useLinkToken();
  const consoleHome = instanceEventsPage
    ? '/console/events'
    : securityPage
      ? '/console/security'
      : '/console';

  const [listing, setListing] = useState<Listing>();
  const [inviteFormVersion, setInviteFormVersion] = useState(0);
  const inviteRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const bindProjectRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const [recoveryFormVersions, setRecoveryFormVersions] = useState<Record<string, number>>({});
  const [websiteFormVersion, setWebsiteFormVersion] = useState(0);
  const [groupFormVersion, setGroupFormVersion] = useState(0);
  const [tokenAuthMethod, setTokenAuthMethod] = useState<'client_secret_basic' | 'client_secret_post'>(
    'client_secret_basic',
  );
  const [reauthenticate, setReauthenticate] = useState(false);
  const [reauthenticated, setReauthenticated] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();
  const [details, setDetails] = useState<Details>();
  const [section, setSection] = useState<Section>('overview');
  const [delivery, setDelivery] = useState<PendingDelivery>();
  const deliveryInProgress = useRef<{ project?: string }>(undefined);
  const deliverySequence = useRef(0);
  const [adminDelivery, setAdminDelivery] = useState(false);
  const view = useRef(0);
  const authEpoch = useRef(0);
  const authenticatedSession = useRef<string | undefined>(undefined);
  const detailsRequest = useRef(0);
  const scopeRequest = useRef(0);
  const selectedProject = useRef('');
  const [refreshing, setRefreshing] = useState(false);
  const [recordStatus, setRecordStatus] = useState<'checking' | 'ready' | 'unavailable'>('checking');
  const [selected, setSelected] = useState('');
  const [showAdministrators, setShowAdministrators] = useState(false);

  // UI shell & modal state
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [createProjectOpen, setCreateProjectOpen] = useState(false);
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectHost, setNewProjectHost] = useState('');
  const [confirmOperatorBind, setConfirmOperatorBind] = useState(false);
  const [createProjectBusy, setCreateProjectBusy] = useState<'bind' | 'draft' | null>(null);
  const [createProjectError, setCreateProjectError] = useState<unknown>();

  const [membersTab, setMembersTab] = useState<'members' | 'invites'>('members');
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [inviteDays, setInviteDays] = useState<'1' | '3' | '7' | '14' | '30'>('7');
  const [memberAction, setMemberAction] = useState<{ id: string; kind: 'recover' | 'status' } | null>(
    null,
  );
  const [inviteResendId, setInviteResendId] = useState<string | null>(null);
  const [registerAppOpen, setRegisterAppOpen] = useState(false);
  const [registerMcpOpen, setRegisterMcpOpen] = useState(false);

  const path = `${base}/projects/${selected}`;

  function clearContext() {
    authEpoch.current++;
    view.current++;
    selectedProject.current = '';
    setSelected('');
    setDetails(undefined);
    setRefreshing(false);
    setSection('overview');
    setShowAdministrators(false);
    setMobileMenuOpen(false);
    setCreateProjectOpen(false);
    setInviteModalOpen(false);
    setRegisterAppOpen(false);
    setRegisterMcpOpen(false);
    setMemberAction(null);
    setInviteResendId(null);
    closeDelivery();
    setReauthenticate(false);
    setReauthenticated(false);
  }

  async function refreshList() {
    const epoch = authEpoch.current;
    const request = ++scopeRequest.current;
    const isCurrent = () => authEpoch.current === epoch && request === scopeRequest.current;
    let updated: Listing;
    try {
      updated = await api<Listing>(base + '/projects', undefined, { isCurrent });
    } catch (err) {
      if (!isCurrent()) return;
      throw err;
    }
    if (!isCurrent()) return;
    if (authenticatedSession.current !== updated.current_session_id) {
      clearContext();
      authenticatedSession.current = updated.current_session_id;
      setError(undefined);
    }
    if (!updated.instance_admin) {
      setShowAdministrators(false);
      if (deliveryInProgress.current && !deliveryInProgress.current.project) closeDelivery();
    }
    const lostProject =
      selectedProject.current && !updated.projects.some(p => p.id === selectedProject.current);
    if (lostProject) {
      clearContext();
      setError(new ApiError(404, 'not_found'));
    }
    setListing(updated);
    return updated;
  }

  useEffect(() => {
    void init(base + '/csrf')
      .then(async () => {
        if (!claimPage) {
          try {
            await refreshList();
          } catch (e) {
            if (!(e instanceof ApiError) || e.status !== 401) throw e;
          }
        }
        setReady(true);
      })
      .catch(setError);
  }, []);

  useEffect(() => {
    function authRequired(event: Event) {
      const code = (event as CustomEvent<string>).detail;
      if (code === 'recent_login_required' && listing && !securityPage) {
        setReauthenticated(false);
        setReauthenticate(true);
      } else if (code === 'authentication_required' && listing) {
        authenticatedSession.current = undefined;
        clearContext();
        setListing(undefined);
        setError(new ApiError(401, code));
      }
    }
    window.addEventListener('signstead-console-auth', authRequired);
    return () => window.removeEventListener('signstead-console-auth', authRequired);
  }, [listing]);

  // Clear createProjectError if it was recent_login_required once reauthenticated
  useEffect(() => {
    if (!(createProjectError instanceof ApiError) || createProjectError.message !== 'recent_login_required') return;
    const clear = () => setCreateProjectError(undefined);
    window.addEventListener('signstead-console-reauthenticated', clear);
    return () => window.removeEventListener('signstead-console-reauthenticated', clear);
  }, [createProjectError]);

  function selectProject(id: string) {
    if (deliveryInProgress.current) return;
    view.current++;
    setMobileMenuOpen(false);
    if (id === selectedProject.current) return;
    selectedProject.current = id;
    setDetails(undefined);
    setError(undefined);
    setReauthenticated(false);
    setTokenAuthMethod('client_secret_basic');
    setSection('overview');
    setMembersTab('members');
    setMemberAction(null);
    setInviteResendId(null);
    setInviteModalOpen(false);
    setRegisterAppOpen(false);
    setRegisterMcpOpen(false);
    setSelected(id);
    setShowAdministrators(false);
    setRefreshing(false);
  }

  async function refreshDetails(projectPath: string, projectView: number) {
    if (view.current !== projectView) return;
    const request = ++detailsRequest.current;
    const isCurrent = () => view.current === projectView && detailsRequest.current === request;
    setRecordStatus('checking');
    try {
      const result = await api<Details>(projectPath, undefined, { isCurrent });
      if (isCurrent()) {
        if (result.project.state !== 'active' && deliveryInProgress.current?.project === result.project.id) {
          closeDelivery();
          setError(new ApiError(409, 'delivery_project_inactive'));
        }
        setDetails(result);
        setRecordStatus('ready');
      }
    } catch (err) {
      if (isCurrent()) {
        if (
          err instanceof ApiError &&
          [403, 404].includes(err.status) &&
          deliveryInProgress.current?.project === selectedProject.current
        ) {
          closeDelivery();
        }
        setRecordStatus('unavailable');
        throw err;
      }
    }
  }

  async function projectError(err: unknown, projectView: number) {
    if (view.current !== projectView) return;
    if (!(err instanceof ApiError)) return;
    if (err.message === 'invite_status_changed' || err.message === 'secret_rotation_changed') {
      report(projectView, err);
    }
    if (err.status === 404 || err.message === 'access_denied') await refreshList();
    if (
      [
        'invite_batch_already_sent',
        'invite_already_pending',
        'invite_status_changed',
        'secret_rotation_changed',
      ].includes(err.message)
    ) {
      await refreshDetails(path, projectView);
    }
    if (
      [
        'project_state_changed',
        'domain_proposal_changed',
        'domain_check_changed',
        'domain_check_expired',
      ].includes(err.message)
    ) {
      await refreshList();
      await refreshDetails(path, projectView);
      report(projectView, err);
    }
  }

  function report(viewAtStart: number, err: unknown) {
    if (view.current === viewAtStart) setError(err);
  }

  function clearError(code: string) {
    setError((err: unknown) => (err instanceof ApiError && err.message === code ? undefined : err));
  }

  useEffect(() => {
    if (!selected) return;
    const projectView = view.current;
    setRefreshing(true);
    void refreshDetails(path, projectView)
      .catch(async err => {
        try {
          await projectError(err, projectView);
          report(projectView, err);
        } catch (refreshErr) {
          report(projectView, refreshErr);
        }
      })
      .finally(() => {
        if (view.current === projectView) setRefreshing(false);
      });
  }, [path, selected]);

  function refreshOverview() {
    if (!selected || selectedProject.current !== selected) return;
    const projectView = view.current;
    void refreshDetails(path, projectView).catch(async err => {
      try {
        await projectError(err, projectView);
        report(projectView, err);
      } catch (refreshErr) {
        report(projectView, refreshErr);
      }
    });
  }

  const hasProjectDelivery = Boolean(delivery);
  useEffect(() => {
    if (!selected || (section !== 'overview' && !hasProjectDelivery)) return;
    const visible = () => {
      if (!document.hidden && hasProjectDelivery) refreshOverview();
    };
    window.addEventListener('focus', refreshOverview);
    document.addEventListener('visibilitychange', visible);
    return () => {
      window.removeEventListener('focus', refreshOverview);
      document.removeEventListener('visibilitychange', visible);
    };
  }, [path, selected, section, hasProjectDelivery]);

  async function changeProject<T = void>(action: string, body: unknown): Promise<T> {
    const projectView = view.current;
    try {
      const result = await api<T>(path + action, body);
      if (view.current === projectView) {
        if (action === '/draft/cancel') selectProject('');
        if (action === '/secrets') clearError('secret_rotation_changed');
        await refreshList();
      }
      await refreshDetails(path, projectView);
      return result;
    } catch (err) {
      await projectError(err, projectView);
      throw err;
    }
  }

  async function bindDraftProject(name: string, host: string) {
    const projectView = view.current;
    const currentProject = details?.project;
    if (!currentProject || currentProject.id !== selected) return;
    try {
      let targetHost = host;
      let targetRevision = currentProject.domain_revision;
      if (name !== currentProject.name || host !== (currentProject.candidate_host ?? '')) {
        await api(path + '/domain/proposal', { name, host });
        if (view.current !== projectView) return;
        const fresh = await api<Details>(path);
        if (view.current !== projectView) return;
        setDetails(fresh);
        targetHost = fresh.project.candidate_host ?? host;
        targetRevision = fresh.project.domain_revision;
      }
      await api(path + '/domain/bind', { host: targetHost, revision: targetRevision });
      if (view.current === projectView) {
        await refreshList();
      }
      await refreshDetails(path, projectView);
    } catch (err) {
      await projectError(err, projectView);
      throw err;
    }
  }

  async function reserveDraftProject(name: string, host: string, operation: 'start' | 'replace') {
    const projectView = view.current;
    const currentProject = details?.project;
    if (!currentProject || currentProject.id !== selected) return;
    try {
      let targetHost = host;
      let targetRevision = currentProject.domain_revision;
      if (
        operation === 'start' &&
        !currentProject.domain_live &&
        (name !== currentProject.name || host !== (currentProject.candidate_host ?? ''))
      ) {
        await api(path + '/domain/proposal', { name, host });
        if (view.current !== projectView) return;
        const fresh = await api<Details>(path);
        if (view.current !== projectView) return;
        setDetails(fresh);
        targetHost = fresh.project.candidate_host ?? host;
        targetRevision = fresh.project.domain_revision;
      }
      await api(path + '/domain/reserve', { host: targetHost, revision: targetRevision, operation });
      if (view.current === projectView) {
        await refreshList();
      }
      await refreshDetails(path, projectView);
    } catch (err) {
      await projectError(err, projectView);
      throw err;
    }
  }

  function changeSecret(proj: Project, target: string, body: SecretChange) {
    return body.operation === 'revoke_previous'
      ? changeProject('/secrets', body)
      : prepareDelivery(proj, target, '/secrets', body);
  }

  async function openAdministrators() {
    selectProject('');
    setShowAdministrators(false);
    setMobileMenuOpen(false);
    setError(undefined);
    const startingView = view.current;
    try {
      const current = await refreshList();
      if (view.current === startingView && current?.instance_admin) setShowAdministrators(true);
    } catch (err) {
      report(startingView, err);
    }
  }

  function closeDelivery() {
    deliveryInProgress.current = undefined;
    setDelivery(undefined);
    setAdminDelivery(false);
  }

  function beginDelivery(projectId?: string): DeliveryAttempt | undefined {
    if (deliveryInProgress.current) return;
    const operation = { project: projectId };
    deliveryInProgress.current = operation;
    if (!projectId) setAdminDelivery(true);
    const isCurrent = () => deliveryInProgress.current === operation;
    return {
      id: ++deliverySequence.current,
      isCurrent,
      close: () => {
        if (isCurrent()) closeDelivery();
      },
    };
  }

  async function prepareDelivery(
    proj: Project,
    target: string,
    action: '/invite' | '/invite/resend' | '/clients' | '/recover' | '/secrets' | McpRegistration,
    body: unknown,
    groups?: string[],
  ) {
    if (!listing) return;
    const attempt = beginDelivery(proj.id);
    if (!attempt) return;
    const session = { email: listing.email, current_session_id: listing.current_session_id };
    const pending = { project: proj, target, groups, session, attempt };
    const projectView = view.current;
    setDelivery(pending);
    let cred: Credential;
    try {
      cred = await api<Credential>(`${base}/projects/${proj.id}${action}`, body, {
        deliverySession: session.current_session_id,
        isCurrent: attempt.isCurrent,
      });
    } catch (err) {
      if (!attempt.isCurrent()) return;
      attempt.close();
      if (err instanceof ApiError && err.message === 'security_session_changed') await refreshList();
      await projectError(err, projectView);
      throw err;
    }
    if (!attempt.isCurrent()) return;
    if (action === '/invite/resend') clearError('invite_status_changed');
    if (action === '/secrets') clearError('secret_rotation_changed');
    setDelivery({ ...pending, credential: cred });
    if (action === '/clients') {
      setTokenAuthMethod('client_secret_basic');
      setWebsiteFormVersion(version => version + 1);
      setRegisterAppOpen(false);
    } else if (action === '/invite') {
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
    if (
      action === '/clients' ||
      action === '/secrets' ||
      action.startsWith('/mcp/') ||
      action.startsWith('/invite')
    ) {
      void refreshDetails(path, projectView).catch(async err => {
        report(projectView, err);
        try {
          await projectError(err, projectView);
        } catch (refreshErr) {
          report(projectView, refreshErr);
        }
      });
    }
  }

  function loseDelivery(err: unknown) {
    closeDelivery();
    setError(err);
    void refreshList().catch(setError);
  }

  function finishReauth() {
    setReauthenticate(false);
    setReauthenticated(true);
    window.dispatchEvent(new Event('signstead-console-reauthenticated'));
  }

  async function handleCreateAndActivateProject() {
    const trimmedName = newProjectName.trim();
    const trimmedHost = newProjectHost.trim();
    if (createProjectBusy || !trimmedName || !trimmedHost || !confirmOperatorBind) return;
    setCreateProjectBusy('bind');
    setCreateProjectError(undefined);
    const fingerprint = `${trimmedName}\0${trimmedHost.toLowerCase()}`;
    if (bindProjectRequest.current?.fingerprint !== fingerprint) {
      bindProjectRequest.current = { fingerprint, id: crypto.randomUUID() };
    }
    try {
      const { id } = await api<{ id: string }>(base + '/projects/bind', {
        name: trimmedName,
        host: trimmedHost,
        request_id: bindProjectRequest.current.id,
      });
      bindProjectRequest.current = undefined;
      setNewProjectName('');
      setNewProjectHost('');
      setConfirmOperatorBind(false);
      setCreateProjectOpen(false);
      await refreshList();
      selectProject(id);
    } catch (err) {
      setCreateProjectError(err);
    } finally {
      setCreateProjectBusy(null);
    }
  }

  async function handleSaveProjectDraft() {
    const trimmedName = newProjectName.trim();
    const trimmedHost = newProjectHost.trim();
    if (createProjectBusy || !trimmedName) return;
    setCreateProjectBusy('draft');
    setCreateProjectError(undefined);
    try {
      const { id } = await api<{ id: string }>(base + '/projects', {
        name: trimmedName,
        host: trimmedHost,
      });
      setNewProjectName('');
      setNewProjectHost('');
      setConfirmOperatorBind(false);
      setCreateProjectOpen(false);
      await refreshList();
      selectProject(id);
    } catch (err) {
      setCreateProjectError(err);
    } finally {
      setCreateProjectBusy(null);
    }
  }

  const renderedView = view.current;
  const isCurrentView = () => view.current === renderedView;
  const stateLabel = (state: Project['state']) =>
    ({
      draft: t('Draft', '草稿'),
      active: t('Active', '已激活'),
      suspended: t('Paused', '已暂停'),
      retired: t('Retired', '已退役'),
    })[state];

  const availableHosts =
    listing?.hosts.filter(
      host =>
        !listing.projects.some(
          p => p.host === host && (p.state !== 'draft' || p.domain_live),
        ),
    ) ?? [];

  const project = details?.project;
  const selectedSummary = listing?.projects.find(item => item.id === selected);
  const activeProjectName = project?.name ?? selectedSummary?.name;
  const activeProjectState = project?.state ?? selectedSummary?.state;
  const credential = delivery?.credential;
  const deliveryLocked = Boolean(delivery) || adminDelivery;

  const projectNav: { key: Section; label: string; icon: IconName; count?: number }[] = [
    { key: 'overview', label: t('Overview', '总览'), icon: 'globe' },
    {
      key: 'websites',
      label: t('Applications', '应用'),
      icon: 'apps',
      count: details && project?.id === selected ? details.clients.length : undefined,
    },
    {
      key: 'members',
      label: t('Members & invites', '成员与邀请'),
      icon: 'users',
      count: details && project?.id === selected ? details.members.length : undefined,
    },
    {
      key: 'groups',
      label: t('Groups', '用户组'),
      icon: 'layers',
      count: details && project?.id === selected ? details.groups.length : undefined,
    },
    { key: 'audit', label: t('Audit log', '审计日志'), icon: 'audit' },
  ];

  const renderReauthCard = (inlineInModal = false) => (
    <section className={inlineInModal ? 'surface-inset' : 'card'}>
      {!inlineInModal && (
        <div className="card-header">
          <div className="card-header-copy">
            <h2>{t('Confirm your identity', '确认你的身份')}</h2>
            <p className="card-description">
              {t(
                'This sensitive action requires a recent login. Confirm with your password or a passkey, then retry.',
                '此敏感操作需要近期登录验证。请通过密码或通行密钥确认后重试。',
              )}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setReauthenticate(false)}
          >
            {t('Dismiss', '关闭')}
          </button>
        </div>
      )}
      <div className={inlineInModal ? 'form-stack' : 'card-body'}>
        {inlineInModal && (
          <div>
            <strong>{t('Confirm your identity', '确认你的身份')}</strong>
            <p className="field-help">
              {t(
                'Confirm your password or passkey below, then submit again.',
                '请在下方确认密码或通行密钥，然后再次提交。',
              )}
            </p>
          </div>
        )}
        <Form
          zh={zh}
          submit={t('Confirm password', '确认密码')}
          action={async fields => {
            await api(base + '/reauthenticate', { password: fields['reauth-password'] });
            finishReauth();
          }}
        >
          <PasswordField
            name="reauth-password"
            label={t('Current password', '当前密码')}
            autoComplete="current-password"
            zh={zh}
          />
        </Form>
        {hasPasskeySupport() && (
          <ConfirmPasskey base={base} zh={zh} done={finishReauth} />
        )}
      </div>
    </section>
  );

  const anyFormModalOpen =
    createProjectOpen ||
    inviteModalOpen ||
    registerAppOpen ||
    (section === 'mcp' && registerMcpOpen);

  const renderModalReauth = () => (
    <>
      {reauthenticate && renderReauthCard(true)}
      {reauthenticated && (
        <Callout tone="success" role="status">
          {t('Identity confirmed. Retry the change.', '身份已确认，请重试操作。')}
        </Callout>
      )}
    </>
  );

  const renderCreateProjectForm = (inModal: boolean) => {
    const trimmedName = newProjectName.trim();
    const trimmedHost = newProjectHost.trim();
    const canBind = Boolean(trimmedName && trimmedHost && confirmOperatorBind);
    return (
      <div className="form-stack">
        <div className="field field-full">
          <Label.Root className="field-label" htmlFor="create-project-name">
            {t('Project name', '项目名称')}
          </Label.Root>
          <input
            id="create-project-name"
            name="name"
            className="input"
            maxLength={100}
            required
            placeholder={t('e.g. Northstar Workspace', '例如：Northstar 工作区')}
            value={newProjectName}
            onChange={e => setNewProjectName(e.target.value)}
          />
        </div>

        <SingleLoginDomainField
          id="project-login-host"
          name="host"
          value={newProjectHost}
          onChange={setNewProjectHost}
          preconfiguredHosts={availableHosts}
          zh={zh}
          optional
        />

        <div className="surface-inset">
          <label className="check-row">
            <input
              type="checkbox"
              name="confirm_operator_bind"
              checked={confirmOperatorBind}
              onChange={e => setConfirmOperatorBind(e.target.checked)}
            />
            <span>
              {t(
                'I control this domain and confirm its HTTPS routing and certificate point to this Signstead instance. (No DNS or HTTPS probe runs for direct binding.)',
                '我控制此域名，并确认其 HTTPS 路由与证书已指向本 Signstead 实例。（直接绑定不会运行 DNS 或 HTTPS 探测。）',
              )}
            </span>
          </label>
        </div>

        {Boolean(createProjectError) && (
          <Callout tone="danger" role="alert">
            {message(createProjectError, zh)}
          </Callout>
        )}

        {inModal && reauthenticate && renderReauthCard(true)}
        {inModal && reauthenticated && (
          <Callout tone="success" role="status">
            {t('Identity confirmed. Retry the change.', '身份已确认，请重试操作。')}
          </Callout>
        )}

        <div className="btn-group">
          <button
            type="button"
            className="btn btn-primary"
            disabled={createProjectBusy !== null || !canBind}
            onClick={() => void handleCreateAndActivateProject()}
          >
            {createProjectBusy === 'bind' ? (
              <span className="spinner" aria-hidden="true" />
            ) : (
              <Icon name="shield" size={16} />
            )}
            {createProjectBusy === 'bind'
              ? t('Creating…', '正在创建…')
              : t('Create & activate project', '创建并直接启用项目')}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={createProjectBusy !== null || !trimmedName}
            onClick={() => void handleSaveProjectDraft()}
          >
            {createProjectBusy === 'draft'
              ? t('Saving…', '正在保存…')
              : t('Save as draft', '保存为草稿')}
          </button>
          {inModal && (
            <button
              type="button"
              className="btn btn-ghost"
              disabled={createProjectBusy !== null}
              onClick={() => setCreateProjectOpen(false)}
            >
              {t('Cancel', '取消')}
            </button>
          )}
        </div>
      </div>
    );
  };

  const showWorkspaceShell = Boolean(listing && !securityPage && !instanceEventsPage);

  return (
    <>
      <Topbar
        homeHref="/console"
        projectName={showWorkspaceShell && selected ? activeProjectName : undefined}
        email={listing && !securityPage ? listing.email : undefined}
        securityHref={listing && !deliveryLocked ? '/console/security' : undefined}
        lang={lang}
        onLangChange={setLang}
        onToggleMobileMenu={showWorkspaceShell ? () => setMobileMenuOpen(v => !v) : undefined}
        mobileMenuOpen={mobileMenuOpen}
        rightSlot={
          listing ? (
            <Form
              zh={zh}
              variant="secondary"
              size="sm"
              submitIcon="logout"
              className="form-inline-action"
              disabled={deliveryLocked}
              submit={t('Sign out', '退出')}
              action={async () => {
                if (deliveryInProgress.current) return;
                await api(base + '/logout', {});
                location.assign('/console');
              }}
            />
          ) : undefined
        }
      />

      {/* ======================== LOADING ======================== */}
      {!ready && !error && (
        <main className="auth-stage">
          <div className="callout callout-info" role="status">
            <span className="spinner" aria-hidden="true" />
            <div className="callout-body">{t('Loading…', '加载中…')}</div>
          </div>
        </main>
      )}

      {/* ======================== UNAUTHENTICATED: CLAIM OR CONSOLE LOGIN ======================== */}
      {ready && !listing && (
        <main className="auth-stage">
          <section className="auth-card">
            <div className="auth-header">
              <span className="auth-context-chip">
                <Icon name={claimPage ? 'shield' : 'lock'} size={14} />
                {claimPage ? t('Initial Instance Setup', '首次实例初始化') : t('Admin Console', '管理控制台')}
              </span>
              <h1>
                {claimPage
                  ? t('Create your administrator account', '创建首位实例管理员')
                  : t('Sign in to Signstead', '登录 Signstead 控制台')}
              </h1>
              <p className="card-description">
                {claimPage
                  ? t(
                      'Claim this Signstead installation with your first administrator account. You can invite additional administrators or add passkeys afterward.',
                      '创建首位实例管理员以认领此 Signstead 实例。完成后可再添加通行密钥或邀请其他管理员。',
                    )
                  : t(
                      'Manage projects, login domains, members, and connected applications.',
                      '管理项目、登录域名、成员与接入的应用。',
                    )}
              </p>
            </div>

            {Boolean(error) && (
              <Callout tone="danger" role="alert">
                {message(error, zh)}
              </Callout>
            )}

            {!claimPage && (
              <>
                <PasskeyLogin base={base} zh={zh} done={() => location.assign(consoleHome)} />
                {hasPasskeySupport() && (
                  <div className="or-divider">
                    <span>{t('or sign in with password', '或使用邮箱和密码登录')}</span>
                  </div>
                )}
              </>
            )}

            <Form
              zh={zh}
              fullWidth
              submit={
                claimPage
                  ? t('Claim instance & create administrator', '认领实例并创建管理员')
                  : t('Sign in', '登录')
              }
              action={async fields => {
                if (claimPage) {
                  if (fields.password !== fields.confirm_password) {
                    throw new ApiError(400, 'password_mismatch');
                  }
                  await api(base + '/claim', {
                    email: fields.email,
                    password: fields.password,
                    token: claimToken,
                  });
                } else {
                  await api(base + '/login', fields);
                }
                location.assign(consoleHome);
              }}
            >
              <Field
                name="email"
                type="email"
                label={claimPage ? t('Administrator email', '管理员邮箱') : t('Email', '邮箱')}
                autocomplete="username"
                placeholder="admin@example.org"
              />
              <PasswordField
                name="password"
                label={t('Password', '密码')}
                autoComplete={claimPage ? 'new-password' : 'current-password'}
                minLength={claimPage ? 12 : undefined}
                showMinLengthHint={claimPage}
                placeholder={claimPage ? t('At least 12 characters', '至少 12 个字符') : undefined}
                zh={zh}
              />
              {claimPage && (
                <PasswordField
                  name="confirm_password"
                  label={t('Confirm password', '确认密码')}
                  autoComplete="new-password"
                  minLength={12}
                  placeholder={t('Re-enter your password', '请再次输入密码')}
                  zh={zh}
                />
              )}
            </Form>
          </section>
          <p className="auth-footer-note">
            {claimPage
              ? t(
                  'This one-time claim link is cleared from your browser address bar on load.',
                  '此一次性认领令牌已在加载后从浏览器地址栏自动清除。',
                )
              : t('Self-hosted identity & website sign-in console', '自托管身份与应用登录管理控制台')}
          </p>
        </main>
      )}

      {/* ======================== /console/security ======================== */}
      {listing && securityPage && (
        <main className="portal-stage">
          <div>
            <a href="/console" className="btn btn-ghost btn-sm">
              ← {t('Back to projects', '返回项目')}
            </a>
          </div>
          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {message(error, zh)}
            </Callout>
          )}
          <AccountSecurity key={listing.email} base={base} zh={zh} />
        </main>
      )}

      {/* ======================== /console/events ======================== */}
      {listing && instanceEventsPage && (
        <main className="portal-stage" style={{ maxWidth: 'var(--content-max-width)' }}>
          <div>
            <a href="/console" className="btn btn-ghost btn-sm">
              ← {t('Back to console', '返回控制台')}
            </a>
          </div>
          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {message(error, zh)}
            </Callout>
          )}
          {reauthenticate && renderReauthCard(false)}
          {reauthenticated && (
            <Callout tone="success" role="status">
              {t('Identity confirmed. Retry the change.', '身份已确认，请重试操作。')}
            </Callout>
          )}
          <div className="page-header">
            <div className="page-header-copy">
              <h1>{t('Instance events', '实例事件')}</h1>
              <p className="page-subtitle">
                {t(
                  'Filter instance-wide security events by prefix, outcome, UTC date range, or correlation ID and export redacted JSON.',
                  '按动作前缀、结果、UTC 日期或关联 ID 筛选实例级安全事件，并支持导出脱敏 JSON。',
                )}
              </p>
            </div>
          </div>
          {listing.instance_admin ? (
            <AuditPanel path={base + '/audit'} zh={zh} />
          ) : (
            <Callout tone="danger" role="alert">
              {t('Access denied.', '无权访问。')}
            </Callout>
          )}
        </main>
      )}

      {/* ======================== MAIN CONSOLE WORKSPACE ======================== */}
      {showWorkspaceShell && listing && (
        <div className="workspace">
          {mobileMenuOpen && (
            <div
              className="sidebar-backdrop"
              aria-hidden="true"
              onClick={() => setMobileMenuOpen(false)}
            />
          )}
          <aside className={`sidebar${mobileMenuOpen ? ' is-open' : ''}`}>
            <nav className="sidebar-nav" aria-label={t('Console navigation', '控制台导航')}>
              <div className="nav-section">
                <div className="nav-section-label">
                  <span>{t('Console', '控制台')}</span>
                </div>
                <button
                  type="button"
                  className="nav-item"
                  aria-current={!selected && !showAdministrators ? 'page' : undefined}
                  disabled={deliveryLocked}
                  onClick={() => {
                    if (deliveryInProgress.current) return;
                    setShowAdministrators(false);
                    selectProject('');
                    const startingView = view.current;
                    void refreshList().catch(err => report(startingView, err));
                  }}
                >
                  <Icon name="folder" size={16} />
                  <span>{t('Projects', '项目')}</span>
                  <span className="nav-item-badge">{listing.projects.length}</span>
                </button>
                {listing.instance_admin && (
                  <button
                    type="button"
                    className="nav-item"
                    aria-current={showAdministrators ? 'page' : undefined}
                    disabled={deliveryLocked}
                    onClick={() => {
                      if (deliveryInProgress.current) return;
                      void openAdministrators();
                    }}
                  >
                    <Icon name="shield" size={16} />
                    <span>{t('Administrators', '管理员')}</span>
                  </button>
                )}
                {listing.instance_admin && !deliveryLocked && (
                  <a className="nav-item" href="/console/events">
                    <Icon name="audit" size={16} />
                    <span>{t('Instance events', '实例事件')}</span>
                  </a>
                )}
                {!deliveryLocked && (
                  <a className="nav-item" href="/console/security">
                    <Icon name="lock" size={16} />
                    <span>{t('Account security', '账号安全')}</span>
                  </a>
                )}
              </div>

              {selected && (
                <>
                  <div className="nav-section nav-section-divider">
                    <div className="project-switcher-box">
                      <div className="project-switcher-meta">
                        <Label.Root htmlFor="project-switch">
                          {t('Current project', '当前项目')}
                        </Label.Root>
                        {activeProjectState && (
                          <StatusBadge tone={stateTone(activeProjectState)}>
                            {stateLabel(activeProjectState)}
                          </StatusBadge>
                        )}
                      </div>
                      <SelectField
                        id="project-switch"
                        ariaLabel={t('Switch project', '切换项目')}
                        value={selected}
                        compact
                        disabled={deliveryLocked}
                        onChange={val => selectProject(val)}
                      >
                        {listing.projects.map(item => (
                          <option value={item.id} key={item.id}>
                            {item.name}
                          </option>
                        ))}
                      </SelectField>
                    </div>
                  </div>

                  <div className="nav-section">
                    <div className="nav-section-label">
                      <span>{t('Project management', '项目管理')}</span>
                    </div>
                    {projectNav.map(item => (
                      <button
                        type="button"
                        className="nav-item"
                        key={item.key}
                        aria-current={section === item.key ? 'page' : undefined}
                        disabled={deliveryLocked}
                        onClick={() => {
                          if (deliveryInProgress.current) return;
                          if (item.key === 'overview') refreshOverview();
                          setSection(item.key);
                          setMobileMenuOpen(false);
                        }}
                      >
                        <Icon name={item.icon} size={16} />
                        <span>{item.label}</span>
                        {item.count !== undefined && (
                          <span className="nav-item-badge">{item.count}</span>
                        )}
                      </button>
                    ))}
                  </div>

                  <div className="nav-section nav-section-divider">
                    <div className="nav-section-label">
                      <span>{t('Optional integrations', '可选集成')}</span>
                      <span className="nav-section-tag">{t('On demand', '按需')}</span>
                    </div>
                    <button
                      type="button"
                      className="nav-item"
                      aria-current={section === 'mcp' ? 'page' : undefined}
                      disabled={deliveryLocked}
                      onClick={() => {
                        if (deliveryInProgress.current) return;
                        setSection('mcp');
                        setMobileMenuOpen(false);
                      }}
                    >
                      <Icon name="plug" size={16} />
                      <span>{t('MCP authorization', 'MCP 授权')}</span>
                    </button>
                  </div>
                </>
              )}
            </nav>
          </aside>

          <main className="workspace-main">
            {Boolean(error) && (
              <Callout tone="danger" role="alert">
                {message(error, zh)}
              </Callout>
            )}

            {reauthenticate && !anyFormModalOpen && renderReauthCard(false)}

            {reauthenticated && !anyFormModalOpen && (
              <Callout tone="success" role="status">
                {t('Identity confirmed. Retry the change.', '身份已确认，请重试操作。')}
              </Callout>
            )}

            {/* ======================== ADMINISTRATORS VIEW ======================== */}
            {showAdministrators && listing.instance_admin && (
              <Administrators
                projects={listing.projects}
                zh={zh}
                beginDelivery={beginDelivery}
                isCurrentView={isCurrentView}
                session={listing}
                refreshScope={refreshList}
              />
            )}

            {/* ======================== PROJECTS DIRECTORY ======================== */}
            {!selected && (!showAdministrators || !listing.instance_admin) && (
              <>
                <div className="page-header">
                  <div className="page-header-copy">
                    <h1>{t('Projects', '项目')}</h1>
                    <p className="page-subtitle">
                      {t(
                        'Each project has an isolated HTTPS login domain, member directory, applications, and signing keys.',
                        '每个项目拥有独立的 HTTPS 登录域名、成员目录、接入应用与签名密钥。',
                      )}
                    </p>
                  </div>
                  {listing.instance_admin && listing.projects.length > 0 && (
                    <div className="page-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => {
                          setCreateProjectError(undefined);
                          setCreateProjectOpen(true);
                        }}
                      >
                        <Icon name="plus" size={16} />
                        {t('New project', '新建项目')}
                      </button>
                    </div>
                  )}
                </div>

                <section className="card">
                  {listing.projects.length > 0 ? (
                    <div className="card-body-flush">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{t('Project', '项目')}</th>
                            <th>{t('Login domain', '登录域名')}</th>
                            <th>{t('Status', '状态')}</th>
                            <th aria-label={t('Actions', '操作')} />
                          </tr>
                        </thead>
                        <tbody>
                          {listing.projects.map(item => (
                            <tr
                              key={item.id}
                              className="is-clickable"
                              onClick={() => selectProject(item.id)}
                            >
                              <td>
                                <button
                                  type="button"
                                  className="row-title-btn"
                                  onClick={e => {
                                    e.stopPropagation();
                                    selectProject(item.id);
                                  }}
                                >
                                  {item.name}
                                </button>
                              </td>
                              <td>
                                <span
                                  className="mono"
                                  style={{ fontSize: '0.85rem', color: 'var(--ink-secondary)' }}
                                >
                                  {item.host ?? item.candidate_host ?? '—'}
                                </span>
                              </td>
                              <td>
                                <StatusBadge tone={stateTone(item.state)}>
                                  {stateLabel(item.state)}
                                </StatusBadge>
                              </td>
                              <td style={{ textAlign: 'end' }}>
                                <span className="btn btn-ghost btn-sm">
                                  {t('Open', '进入')}
                                  <Icon name="chevron-right" size={15} />
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <EmptyState
                      icon="folder"
                      title={
                        listing.instance_admin
                          ? t('No projects yet', '尚无项目')
                          : t('No projects assigned yet', '尚未分配项目')
                      }
                      description={
                        listing.instance_admin
                          ? t(
                              'Create your first project below to bind a login domain, invite members, and connect OIDC websites.',
                              '在下方创建第一个项目，绑定登录域名、邀请成员并接入网站应用。',
                            )
                          : t(
                              'Ask an instance administrator to delegate a project to your account.',
                              '请联系实例管理员为你的账号委派项目权限。',
                            )
                      }
                    />
                  )}
                </section>

                {/* Inline Quick Create ONLY when projects list is empty (zero duplicate clutter when populated!) */}
                {listing.instance_admin && listing.projects.length === 0 && (
                  <section className="card">
                    <div className="card-header">
                      <div className="card-header-copy">
                        <h2>{t('Create your first project', '创建首个项目')}</h2>
                        <p className="card-description">
                          {t(
                            'Enter a project name and login domain to activate immediately, or save as draft to configure DNS later.',
                            '填写项目名称与登录域名即可一步创建并启用，或先保存为草稿稍后配置。',
                          )}
                        </p>
                      </div>
                    </div>
                    <div className="card-body">{renderCreateProjectForm(false)}</div>
                  </section>
                )}

                {/* Create Project Modal when projects list is populated */}
                <ModalDialog
                  open={createProjectOpen}
                  onClose={() => setCreateProjectOpen(false)}
                  zh={zh}
                  title={t('Create a project', '创建项目')}
                  description={t(
                    'Bind your own login domain immediately, or save a draft for later or external DNS verification.',
                    '输入自有登录域名即可一步创建并启用，或先保存为草稿以稍后配置或交由外部 DNS 核验。',
                  )}
                >
                  {renderCreateProjectForm(true)}
                </ModalDialog>
              </>
            )}

            {/* ======================== PROJECT LOADING ======================== */}
            {selected && refreshing && !details && (
              <div className="callout callout-info" role="status">
                <span className="spinner" aria-hidden="true" />
                <div className="callout-body">{t('Loading…', '加载中…')}</div>
              </div>
            )}

            {/* ======================== PROJECT WORKSPACE SECTIONS ======================== */}
            {details && project?.id === selected && (
              <>
                {/* ---------- OVERVIEW ---------- */}
                {section === 'overview' && (
                  <>
                    <div className="page-header">
                      <div className="page-header-copy">
                        <span className="page-eyebrow">
                          <span>{project.name}</span>
                          <span>·</span>
                          <StatusBadge tone={stateTone(project.state)}>
                            {stateLabel(project.state)}
                          </StatusBadge>
                        </span>
                        <h1>{t('Project overview', '项目总览')}</h1>
                      </div>
                    </div>

                    {/* 4-Card KPI Strip */}
                    <div className="stat-grid">
                      <div className="stat-card">
                        <span className="stat-label">{t('Login domain', '登录域名')}</span>
                        <span
                          className="stat-value stat-value-host mono"
                          title={project.host ?? project.candidate_host ?? undefined}
                        >
                          {project.host ?? project.candidate_host ?? '—'}
                        </span>
                        <span className="stat-meta">
                          {project.state === 'active'
                            ? t('HTTPS issuer live', 'HTTPS 签发入口已就绪')
                            : project.state === 'suspended'
                              ? t('Sign-in paused', '登录已暂停')
                              : project.state === 'retired'
                                ? t('Permanently retired', '已永久退役')
                                : t('Awaiting activation', '等待绑定启用')}
                        </span>
                      </div>

                      <button
                        type="button"
                        className="stat-card"
                        onClick={() => setSection('websites')}
                      >
                        <span className="stat-label">{t('Applications', '应用')}</span>
                        <span className="stat-value">{details.clients.length}</span>
                        <span className="stat-meta">{t('OIDC websites →', 'OIDC 网站接入 →')}</span>
                      </button>

                      <button
                        type="button"
                        className="stat-card"
                        onClick={() => setSection('members')}
                      >
                        <span className="stat-label">{t('Members', '成员')}</span>
                        <span className="stat-value">{details.members.length}</span>
                        <span className="stat-meta">
                          {(() => {
                            const pendingCount = details.invites.filter(
                              i => i.status === 'pending',
                            ).length;
                            return pendingCount > 0
                              ? t(
                                  `${pendingCount} pending invite${pendingCount === 1 ? '' : 's'} →`,
                                  `${pendingCount} 条待接受邀请 →`,
                                )
                              : t('Manage members →', '管理成员与邀请 →');
                          })()}
                        </span>
                      </button>

                      <button
                        type="button"
                        className="stat-card"
                        onClick={() => setSection('groups')}
                      >
                        <span className="stat-label">{t('Groups', '用户组')}</span>
                        <span className="stat-value">{details.groups.length}</span>
                        <span className="stat-meta">
                          {t('Role-based app access →', '按组分配应用访问 →')}
                        </span>
                      </button>
                    </div>

                    {/* Login Domain Lifecycle Card */}
                    <DomainPanel
                      key={project.id}
                      project={project}
                      instance={listing.instance_admin}
                      zh={zh}
                      change={changeProject}
                      bindDraft={bindDraftProject}
                      reserveDraft={reserveDraftProject}
                      websites={details.clients.map(client => client.name)}
                      preconfiguredHosts={availableHosts}
                      record={recordStatus === 'ready' ? details.domain_record : undefined}
                      recordStatus={recordStatus}
                      refresh={refreshOverview}
                      onOpenApplications={() => setSection('websites')}
                    />

                    {/* Lifecycle & Danger Zone (Instance Admin Only) */}
                    {project.state !== 'retired' && listing.instance_admin && (
                      <section className="card card-danger">
                        <div className="card-header">
                          <div className="card-header-copy">
                            <h2>{t('Lifecycle & danger zone', '生命周期与危险操作')}</h2>
                            <p className="card-description">
                              {project.state === 'draft'
                                ? t(
                                    'Release this draft project and free its unused domain candidate.',
                                    '取消此草稿项目并释放未启用的域名配置。',
                                  )
                                : t(
                                    'Pause temporarily to interrupt sign-in, or permanently retire this project and its login domain.',
                                    '临时暂停会立即中断登录；永久退役将不可逆地关闭项目登录域名。',
                                  )}
                            </p>
                          </div>
                        </div>
                        <div className="card-body">
                          {project.state === 'active' && (
                            <div className="surface-inset">
                              <h3>{t('Pause login domain', '暂停登录域名')}</h3>
                              <p className="field-help">
                                {t(
                                  'Stops member sign-in and immediately revokes Signstead sessions, pending invitations, and protocol credentials. Existing website sessions remain managed by each website.',
                                  '立即暂停成员登录，并吊销 Signstead 会话、待接受邀请与协议凭据。网站已建立的本地会话由各网站自行管理。',
                                )}
                              </p>
                              <Form
                                zh={zh}
                                variant="danger-outline"
                                size="sm"
                                submit={t('Pause login domain', '暂停登录域名')}
                                action={() => changeProject('/domain/pause', {})}
                              >
                                <label className="check-row">
                                  <input type="checkbox" required />
                                  <span>
                                    {t(
                                      'Pause sign-in and revoke project sessions, pending invitations and protocol credentials.',
                                      '暂停登录并吊销项目会话、待接受邀请和协议凭据。',
                                    )}
                                  </span>
                                </label>
                              </Form>
                            </div>
                          )}

                          <div className="surface-inset">
                            <h3>
                              {project.state === 'draft'
                                ? t('Release draft', '取消草稿')
                                : t('Retire login domain', '退役登录域名')}
                            </h3>
                            <p className="field-help">
                              {project.state === 'draft'
                                ? t(
                                    'Cancels this draft project and releases any unused hostname.',
                                    '取消此草稿项目并释放未使用的域名。',
                                  )
                                : t(
                                    'Retirement is permanent. It revokes Signstead sessions and shuts down the project login domain. Existing website sessions are managed by each website.',
                                    '退役不可逆，将吊销 Signstead 会话并关闭项目登录域名。现有网站会话由各网站自行管理。',
                                  )}
                            </p>
                            <Form
                              key={project.state}
                              zh={zh}
                              variant="danger"
                              size="sm"
                              submit={
                                project.state === 'draft'
                                  ? t('Release draft', '取消草稿')
                                  : t('Permanently retire project', '永久退役项目')
                              }
                              action={() =>
                                project.state === 'draft'
                                  ? changeProject('/draft/cancel', {})
                                  : changeProject('/retire', { expected_state: project.state })
                              }
                            >
                              <label className="check-row">
                                <input required type="checkbox" />
                                <span>{t('Confirm this change', '确认此变更')}</span>
                              </label>
                            </Form>
                          </div>
                        </div>
                      </section>
                    )}
                  </>
                )}

                {/* ---------- MEMBERS & INVITES ---------- */}
                {section === 'members' && (
                  <>
                    <div className="page-header">
                      <div className="page-header-copy">
                        <span className="page-eyebrow">
                          <span>{project.name}</span>
                          <span>·</span>
                          <StatusBadge tone={stateTone(project.state)}>
                            {stateLabel(project.state)}
                          </StatusBadge>
                        </span>
                        <h1>{t('Members & invites', '成员与邀请')}</h1>
                        <p className="page-subtitle">
                          {t(
                            'Manage project accounts, generate private single-use invitation links, and help locked-out members recover access.',
                            '管理项目成员、生成私下发送的一次性邀请链接，并在核实身份后协助成员恢复账号。',
                          )}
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
                            {t('Invite members', '邀请成员')}
                          </button>
                        </div>
                      )}
                    </div>

                    {project.state !== 'active' && (
                      <Callout tone="warning">
                        {t(
                          'Project sign-in is currently inactive. Activate the project to invite or manage members.',
                          '项目当前未处于激活状态，启用后即可邀请或管理成员。',
                        )}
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
                        {t('Members', '成员')}
                        <span className="tab-count">{details.members.length}</span>
                      </button>
                      <button
                        type="button"
                        role="tab"
                        className="tab-btn"
                        aria-selected={membersTab === 'invites'}
                        onClick={() => setMembersTab('invites')}
                      >
                        {t('Invitation history', '邀请记录')}
                        <span className="tab-count">{details.invites.length}</span>
                      </button>
                    </div>

                    {membersTab === 'members' ? (
                      <section className="card">
                        {details.members.length > 0 ? (
                          <ul className="item-list">
                            {details.members.map(member => {
                              const memberGroups = details.groups.filter(g =>
                                g.member_ids.includes(member.id),
                              );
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
                                      {member.disabled ? (
                                        <StatusBadge tone="danger">
                                          {t('Disabled', '已禁用')}
                                        </StatusBadge>
                                      ) : (
                                        <StatusBadge tone="success">
                                          {t('Active', '正常')}
                                        </StatusBadge>
                                      )}
                                    </div>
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

                                  {project.state === 'active' && (
                                    <div className="btn-group">
                                      {!member.disabled && (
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
                                          {t('Recover account', '恢复账号')}
                                        </button>
                                      )}
                                      <button
                                        type="button"
                                        className={`btn btn-sm ${
                                          member.disabled ? 'btn-secondary' : 'btn-danger-outline'
                                        }`}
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
                                          ? t('Enable member', '启用成员')
                                          : t('Disable member', '禁用成员')}
                                      </button>
                                    </div>
                                  )}

                                  {project.state === 'active' && isRecovering && !member.disabled && (
                                    <div className="row-action-panel">
                                      <p className="field-help">
                                        {t(
                                          'Verify the member’s identity before generating a 30-minute private recovery link.',
                                          '请先核实成员身份，再私下发送有效期 30 分钟的恢复链接。',
                                        )}
                                      </p>
                                      <Form
                                        key={
                                          recoveryFormVersions[project.id + '/' + member.email] ?? 0
                                        }
                                        zh={zh}
                                        variant="secondary"
                                        size="sm"
                                        submit={t('Create recovery link', '创建恢复链接')}
                                        extraActions={
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() => setMemberAction(null)}
                                          >
                                            {t('Cancel', '取消')}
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
                                            {t(
                                              'Revoke existing passkeys and sessions now',
                                              '立即吊销现有通行密钥及会话',
                                            )}
                                          </span>
                                        </label>
                                      </Form>
                                    </div>
                                  )}

                                  {project.state === 'active' && isStatusEditing && (
                                    <div className="row-action-panel">
                                      <p className="field-help">
                                        {member.disabled
                                          ? t(
                                              'Restores sign-in and existing assignments. The member must sign in and reconnect again.',
                                              '恢复登录及原有准入。该成员需要重新登录并重新连接应用。',
                                            )
                                          : t(
                                              'Ends Signstead sessions, pending requests tied to this member, and website and MCP credentials. Keeps the account, passkeys and assignments. Websites manage sessions they already created.',
                                              '结束该成员的 Signstead 会话、关联的待处理请求及网站和 MCP 凭据。保留账号、通行密钥与准入。网站已创建的本地会话由网站管理。',
                                            )}
                                      </p>
                                      <Form
                                        key={String(member.disabled)}
                                        zh={zh}
                                        variant={member.disabled ? 'primary' : 'danger'}
                                        size="sm"
                                        submit={
                                          member.disabled
                                            ? t('Enable member', '启用成员')
                                            : t('Disable member', '禁用成员')
                                        }
                                        extraActions={
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() => setMemberAction(null)}
                                          >
                                            {t('Cancel', '取消')}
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
                                            {t('Confirm membership change', '确认变更成员状态')}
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
                            title={t('No members yet', '尚无成员')}
                            description={t(
                              'Invite yourself or teammates to start signing in on this project’s login domain.',
                              '邀请自己或团队成员加入此项目，并获取一次性私密邀请链接。',
                            )}
                            action={
                              project.state === 'active' ? (
                                <button
                                  type="button"
                                  className="btn btn-primary"
                                  onClick={() => setInviteModalOpen(true)}
                                >
                                  <Icon name="plus" size={16} />
                                  {t('Invite your first member', '邀请首位成员')}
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
                                pending: t('Pending', '待接受'),
                                accepted: t('Accepted', '已接受'),
                                expired: t('Expired', '已过期'),
                                revoked: t('Revoked', '已撤销'),
                                replaced: t('Replaced or closed', '已替换或关闭'),
                              };
                              const canResend =
                                project.state === 'active' &&
                                ['pending', 'expired', 'revoked'].includes(invite.status) &&
                                !details.members.some(
                                  member => member.email === invite.email && member.disabled,
                                );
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
                                      <StatusBadge tone={inviteTone(invite.status)}>
                                        {statusLabels[invite.status]}
                                      </StatusBadge>
                                    </div>
                                    <div className="item-row-meta">
                                      <span>
                                        {t('Expires', '过期时间')}{' '}
                                        <time dateTime={invite.expires_at}>
                                          {new Date(invite.expires_at).toLocaleString(
                                            zh ? 'zh-CN' : 'en',
                                          )}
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
                                      {invite.status === 'pending' && (
                                        <Form
                                          zh={zh}
                                          variant="danger-outline"
                                          size="sm"
                                          className="form-inline-action"
                                          submit={t('Revoke invitation', '撤销邀请')}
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
                                          {t('Replace & resend', '替换旧链接并重发')}
                                        </button>
                                      )}
                                    </div>
                                  )}

                                  {canResend && isResending && (
                                    <div className="row-action-panel">
                                      <Form
                                        key={invite.status}
                                        zh={zh}
                                        variant="secondary"
                                        size="sm"
                                        submit={t('Resend invitation', '重新签发邀请')}
                                        extraActions={
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() => setInviteResendId(null)}
                                          >
                                            {t('Cancel', '取消')}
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
                                          <span>{t('Replace the old link', '替换旧链接')}</span>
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
                            title={t('No invitations yet', '尚无邀请记录')}
                            description={t(
                              'Invitation links you create will appear here with their live status.',
                              '已创建的邀请链接及其当前状态会显示在这里。',
                            )}
                          />
                        )}
                      </section>
                    )}

                    {/* Invite Members ModalDialog */}
                    <ModalDialog
                      open={inviteModalOpen}
                      onClose={() => setInviteModalOpen(false)}
                      zh={zh}
                      title={t('Invite members', '邀请成员')}
                      description={t(
                        'Signstead generates private single-use links for you to copy and send—no SMTP server required.',
                        'Signstead 会生成一次性私密链接供你复制发送，无需配置 SMTP 邮件服务器。',
                      )}
                    >
                      <div className="form-stack">
                        {renderModalReauth()}
                        <Form
                          key={inviteFormVersion}
                          zh={zh}
                          submit={t('Generate invitation links', '生成邀请链接')}
                        extraActions={
                          <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={() => setInviteModalOpen(false)}
                          >
                            {t('Cancel', '取消')}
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
                          };
                          const fingerprint = JSON.stringify([project.id, request]);
                          if (inviteRequest.current?.fingerprint !== fingerprint) {
                            inviteRequest.current = { fingerprint, id: crypto.randomUUID() };
                          }
                          return prepareDelivery(
                            project,
                            emails.length === 1 ? emails[0] : t('Multiple recipients', '多个收件人'),
                            '/invite',
                            { ...request, request_id: inviteRequest.current.id },
                            groups.map(group => group.name),
                          );
                        }}
                      >
                        <div className="field field-full">
                          <div className="field-label-row">
                            <Label.Root className="field-label" htmlFor="invite-emails">
                              {t('Member email addresses', '成员邮箱')}
                            </Label.Root>
                            <span className="field-optional">
                              {t('Up to 50 · one per line or comma-separated', '最多 50 个 · 每行一个或逗号分隔')}
                            </span>
                          </div>
                          <textarea
                            id="invite-emails"
                            name="email"
                            className="textarea"
                            rows={3}
                            required
                            maxLength={13000}
                            placeholder={listing.email}
                            aria-describedby="member-email-help"
                          />
                          <p id="member-email-help" className="field-help">
                            {t(
                              'Enter up to 50 emails, one per line or separated by commas. Invalid or duplicate addresses stop the whole batch. Use the invitation list to replace an existing link.',
                              '最多输入 50 个邮箱，每行一个或用逗号分隔。存在无效或重复邮箱时，整批不会签发。请在邀请列表中替换已有链接。',
                            )}
                          </p>
                        </div>

                        <SegmentedControl
                          name="days"
                          label={t('Link validity', '邀请有效期')}
                          value={inviteDays}
                          onChange={setInviteDays}
                          options={[
                            { value: '1', label: zh ? '1 天' : '1 day' },
                            { value: '3', label: zh ? '3 天' : '3 days' },
                            { value: '7', label: zh ? '7 天' : '7 days' },
                            { value: '14', label: zh ? '14 天' : '14 days' },
                            { value: '30', label: zh ? '30 天' : '30 days' },
                          ]}
                        />

                        {details.groups.length > 0 && (
                          <div className="field field-full">
                            <span className="field-label">
                              {t('Initial groups', '初始用户组')}{' '}
                              <span className="field-optional">({t('optional', '可选')})</span>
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
                        <span className="page-eyebrow">
                          <span>{project.name}</span>
                          <span>·</span>
                          <StatusBadge tone={stateTone(project.state)}>
                            {stateLabel(project.state)}
                          </StatusBadge>
                        </span>
                        <h1>{t('Groups', '用户组')}</h1>
                        <p className="page-subtitle">
                          {t(
                            'Organize members into groups to grant application access cleanly at scale.',
                            '将成员归入用户组，统一分配网站应用与资源权限。',
                          )}
                        </p>
                      </div>
                    </div>

                    {project.state === 'active' && (
                      <section className="card">
                        <div className="card-body">
                          <Form
                            key={groupFormVersion}
                            zh={zh}
                            submitIcon="plus"
                            submit={t('Create group', '创建用户组')}
                            action={async fields => {
                              await changeProject('/groups', { name: fields['group-name'] });
                              setGroupFormVersion(v => v + 1);
                            }}
                          >
                            <Field
                              name="group-name"
                              label={t('Create a group', '创建用户组')}
                              placeholder={t('e.g. Engineering, Operations', '例如：研发组、运维组')}
                            />
                          </Form>
                        </div>
                      </section>
                    )}

                    {!details.groups.length ? (
                      <section className="card">
                        <EmptyState
                          icon="layers"
                          title={t('No groups yet', '尚无用户组')}
                          description={t(
                            'Create a group above to assign applications to multiple members at once.',
                            '在上方创建用户组，即可批量为成员分配应用访问权限。',
                          )}
                        />
                      </section>
                    ) : (
                      details.groups.map(group => {
                        const groupPath = '/groups/' + group.id;
                        const groupMembers = details.members.filter(m =>
                          group.member_ids.includes(m.id),
                        );
                        const available = details.members.filter(
                          m => !group.member_ids.includes(m.id),
                        );
                        const assignedApps = details.clients
                          .filter(c =>
                            details.group_grants.some(
                              gg => gg.group_id === group.id && gg.client_id === c.id,
                            ),
                          )
                          .map(c => c.name);

                        return (
                          <section className="card" aria-label={group.name} key={group.id}>
                            <div className="card-header">
                              <div className="card-header-copy">
                                <div className="item-row-title">
                                  <h2>{group.name}</h2>
                                  <StatusBadge tone="neutral" dot={false}>
                                    {t(
                                      `${group.member_ids.length} ${group.member_ids.length === 1 ? 'member' : 'members'}`,
                                      `${group.member_ids.length} 位成员`,
                                    )}
                                  </StatusBadge>
                                </div>
                                {assignedApps.length > 0 && (
                                  <p className="card-description">
                                    {t('Assigned to:', '已分配应用：')} {assignedApps.join(', ')}
                                  </p>
                                )}
                              </div>
                              {project.state === 'active' && (
                                <details className="disclosure">
                                  <summary>
                                    <span>{t('Rename', '重命名')}</span>
                                    <Icon name="chevron-down" size={16} />
                                  </summary>
                                  <div className="disclosure-body">
                                    <Form
                                      zh={zh}
                                      variant="secondary"
                                      size="sm"
                                      submit={t('Rename group', '重命名用户组')}
                                      action={fields =>
                                        changeProject(groupPath + '/rename', {
                                          name: fields['name-' + group.id],
                                        })
                                      }
                                    >
                                      <Field
                                        key={group.name}
                                        name={'name-' + group.id}
                                        label={t('Group name', '组名称')}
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
                                    fontSize: '0.875rem',
                                    color: 'var(--ink-muted)',
                                    marginBottom: '0.5rem',
                                  }}
                                >
                                  {t('Group members', '组成员')}
                                </h3>
                                {!groupMembers.length ? (
                                  <p className="field-help">
                                    {t('No members in this group.', '此组暂无成员。')}
                                  </p>
                                ) : (
                                  <ul className="item-list item-list-bordered">
                                    {groupMembers.map(member => (
                                      <li className="item-row item-row-compact" key={member.id}>
                                        <span>{member.email}</span>
                                        {project.state === 'active' && (
                                          <Form
                                            zh={zh}
                                            variant="ghost"
                                            size="sm"
                                            className="form-inline-action"
                                            submit={t('Remove member', '移除成员')}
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
                                  zh={zh}
                                  variant="secondary"
                                  submitIcon="plus"
                                  submit={t('Add member', '添加成员')}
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
                                    label={t('Add member to group', '添加成员到该组')}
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
                                    <span>{t('Delete group', '删除用户组')}</span>
                                    <Icon name="chevron-down" size={16} />
                                  </summary>
                                  <div className="disclosure-body">
                                    <Form
                                      zh={zh}
                                      variant="danger"
                                      size="sm"
                                      submit={t('Delete group', '删除用户组')}
                                      action={() => changeProject(groupPath + '/delete', {})}
                                    >
                                      <label className="check-row">
                                        <input type="checkbox" required />
                                        <span>
                                          {t(
                                            'Delete this group, remove its website assignments, and cancel pending invitations that include it.',
                                            '删除此组，移除其网站分配，并取消包含此组的待接受邀请。',
                                          )}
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

                {/* ---------- APPLICATIONS (WEBSITES) ---------- */}
                {section === 'websites' && (
                  <>
                    <div className="page-header">
                      <div className="page-header-copy">
                        <span className="page-eyebrow">
                          <span>{project.name}</span>
                          <span>·</span>
                          <StatusBadge tone={stateTone(project.state)}>
                            {stateLabel(project.state)}
                          </StatusBadge>
                        </span>
                        <h1>{t('Applications', '应用')}</h1>
                        <p className="page-subtitle">
                          {t(
                            'Register first-party OIDC websites, rotate client secrets with 24-hour overlap, and control who can sign in.',
                            '登记一方 OIDC 网站、执行 24 小时平滑密钥轮换，并管理可登录的成员与用户组。',
                          )}
                        </p>
                      </div>
                      {project.state === 'active' && (
                        <div className="page-actions">
                          <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => setRegisterAppOpen(true)}
                          >
                            <Icon name="plus" size={16} />
                            {t('Register application', '登记应用')}
                          </button>
                        </div>
                      )}
                    </div>

                    {project.state !== 'active' && (
                      <Callout tone="warning">
                        {t(
                          'Project sign-in is unavailable. Saved assignments are shown below.',
                          '项目登录当前不可用。下方仍显示已保存的准入配置。',
                        )}
                      </Callout>
                    )}

                    {!details.clients.length ? (
                      <section className="card">
                        <EmptyState
                          icon="apps"
                          title={t('No applications registered', '尚未登记应用')}
                          description={t(
                            'Register your first OIDC website to receive a client ID and one-time client secret.',
                            '登记首个 OIDC 网站以获取客户端 ID 与一次性客户端密钥。',
                          )}
                          action={
                            project.state === 'active' ? (
                              <button
                                type="button"
                                className="btn btn-primary"
                                onClick={() => setRegisterAppOpen(true)}
                              >
                                <Icon name="plus" size={16} />
                                {t('Register application', '登记应用')}
                              </button>
                            ) : undefined
                          }
                        />
                      </section>
                    ) : (
                      details.clients.map(client => {
                        const directGrants = details.grants.filter(g => g.client_id === client.id);
                        const groupGrants = details.group_grants.filter(
                          g => g.client_id === client.id,
                        );
                        const unassignedGroups = details.groups.filter(
                          group => !groupGrants.some(grant => grant.group_id === group.id),
                        );
                        const unassignedMembers = details.members.filter(
                          member => !directGrants.some(grant => grant.user_id === member.id),
                        );

                        return (
                          <section className="card" key={client.id}>
                            <div className="card-header">
                              <div className="card-header-copy">
                                <div className="item-row-title">
                                  <h2>{client.name}</h2>
                                  <StatusBadge tone="info" dot={false}>
                                    {client.token_auth_method}
                                  </StatusBadge>
                                  <StatusBadge
                                    tone={client.allow_no_pkce ? 'warning' : 'success'}
                                    dot={false}
                                  >
                                    {client.allow_no_pkce
                                      ? t('Legacy no-PKCE enabled', '已开启旧版无 PKCE 兼容')
                                      : t('PKCE S256 required', '强制 PKCE S256')}
                                  </StatusBadge>
                                </div>
                                <p className="card-description mono">{client.login_uri}</p>
                              </div>
                            </div>

                            <div className="card-body">
                              <div className="kv-grid">
                                <div className="kv-item">
                                  <span className="kv-label">{t('Client ID', '客户端 ID')}</span>
                                  <code className="kv-value">{client.id}</code>
                                </div>
                                <div className="kv-item">
                                  <span className="kv-label">{t('Callback URL', '回调 URL')}</span>
                                  <span className="kv-value mono" style={{ fontSize: '0.84rem' }}>
                                    {client.redirect_uri}
                                  </span>
                                </div>
                                <div className="kv-item">
                                  <span className="kv-label">
                                    {t('Website login URL', '网站登录 URL')}
                                  </span>
                                  <span className="kv-value mono" style={{ fontSize: '0.84rem' }}>
                                    {client.login_uri}
                                  </span>
                                </div>
                              </div>

                              <SecretRotation
                                object={client}
                                kind="website"
                                active={project.state === 'active'}
                                zh={zh}
                                change={(name, body) => changeSecret(project, name, body)}
                              />

                              <div className="form-grid-2">
                                {/* Group Assignments */}
                                <div className="surface-inset">
                                  <h3 style={{ fontSize: '0.9rem' }}>
                                    {t('Group assignments', '用户组分配')}
                                  </h3>
                                  {groupGrants.length === 0 ? (
                                    <p className="field-help">
                                      {t('No groups assigned.', '尚未分配用户组。')}
                                    </p>
                                  ) : (
                                    <ul className="item-list item-list-bordered">
                                      {groupGrants.map(grant => (
                                        <li
                                          className="item-row item-row-compact"
                                          key={grant.group_id}
                                        >
                                          <span>
                                            {
                                              details.groups.find(g => g.id === grant.group_id)
                                                ?.name
                                            }
                                          </span>
                                          {project.state === 'active' && (
                                            <Form
                                              zh={zh}
                                              variant="ghost"
                                              size="sm"
                                              className="form-inline-action"
                                              submit={t('Remove group access', '移除组准入')}
                                              action={() =>
                                                changeProject(
                                                  '/groups/' + grant.group_id + '/grant',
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
                                      zh={zh}
                                      variant="secondary"
                                      size="sm"
                                      submit={t('Assign group', '分配给用户组')}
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
                                        label={t('Group', '用户组')}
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
                                  <h3 style={{ fontSize: '0.9rem' }}>
                                    {t('Direct member access', '直接分配成员')}
                                  </h3>
                                  {directGrants.length === 0 ? (
                                    <p className="field-help">
                                      {t('No direct member grants.', '尚未直接分配成员。')}
                                    </p>
                                  ) : (
                                    <ul className="item-list item-list-bordered">
                                      {directGrants.map(grant => (
                                        <li
                                          className="item-row item-row-compact"
                                          key={grant.user_id}
                                        >
                                          <span style={{ fontSize: 'var(--text-sm)' }}>
                                            {
                                              details.members.find(m => m.id === grant.user_id)
                                                ?.email
                                            }
                                          </span>
                                          {project.state === 'active' && (
                                            <Form
                                              zh={zh}
                                              variant="ghost"
                                              size="sm"
                                              className="form-inline-action"
                                              submit={t('Remove access', '移除准入')}
                                              action={() =>
                                                changeProject('/grant', { ...grant, allow: false })
                                              }
                                            />
                                          )}
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                  {project.state === 'active' && unassignedMembers.length > 0 && (
                                    <Form
                                      zh={zh}
                                      variant="secondary"
                                      size="sm"
                                      submit={t('Assign website', '分配网站')}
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
                                        label={t('Member', '成员')}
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
                                details.access.some(s => s.client_id === client.id)) && (
                                <div>
                                  <h3
                                    style={{
                                      fontSize: '0.875rem',
                                      color: 'var(--ink-muted)',
                                      marginBottom: '0.5rem',
                                    }}
                                  >
                                    {t('Effective configured access', '已配置的准入')}
                                  </h3>
                                  <div className="tag-list">
                                    {details.members.map(member => {
                                      const sources = details.access.filter(
                                        s => s.client_id === client.id && s.user_id === member.id,
                                      );
                                      if (!sources.length) return null;
                                      const sourceText = sources
                                        .map(s =>
                                          s.group_id
                                            ? t('Group', '用户组') +
                                              ' ' +
                                              details.groups.find(g => g.id === s.group_id)?.name
                                            : t('Direct', '直接分配'),
                                        )
                                        .join(' · ');
                                      return (
                                        <span
                                          key={member.id}
                                          className={`tag${member.disabled ? ' tag-danger' : ''}`}
                                        >
                                          {member.email} · {sourceText}
                                          {member.disabled
                                            ? ` · ${t('Unavailable: member disabled', '不可用：成员已禁用')}`
                                            : ''}
                                        </span>
                                      );
                                    })}
                                  </div>
                                </div>
                              )}
                            </div>
                          </section>
                        );
                      })
                    )}

                    {/* Register Application ModalDialog */}
                    <ModalDialog
                      open={registerAppOpen}
                      onClose={() => setRegisterAppOpen(false)}
                      zh={zh}
                      title={t('Register an application', '登记应用')}
                      description={t(
                        `Create a first-party OIDC client on ${project.name}.`,
                        `为 ${project.name} 创建一方 OIDC 客户端。`,
                      )}
                    >
                      <div className="form-stack">
                        {renderModalReauth()}
                        <Form
                          key={websiteFormVersion}
                          zh={zh}
                          submit={t('Register website', '登记网站')}
                        extraActions={
                          <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={() => setRegisterAppOpen(false)}
                          >
                            {t('Cancel', '取消')}
                          </button>
                        }
                        action={fields =>
                          prepareDelivery(project, fields.name.trim(), '/clients', {
                            ...fields,
                            trusted: fields.trusted === 'on',
                            allow_no_pkce: fields.allow_no_pkce === 'on',
                          })
                        }
                      >
                        <Field
                          name="name"
                          label={t('Website name', '网站名称')}
                          placeholder={t('e.g. Northstar Wiki', '例如：内部文档站')}
                        />
                        <Field
                          name="redirect_uri"
                          type="url"
                          mono
                          label={t('Exact HTTPS callback URL', '精确 HTTPS 回调 URL')}
                          placeholder="https://app.example.org/oidc/callback"
                        />
                        <Field
                          name="login_uri"
                          type="url"
                          mono
                          label={t('Website login URL', '网站登录 URL')}
                          placeholder="https://app.example.org/login"
                        />
                        <SegmentedControl
                          name="token_auth_method"
                          label={t('Token authentication', '令牌端点认证')}
                          value={tokenAuthMethod}
                          onChange={setTokenAuthMethod}
                          options={[
                            { value: 'client_secret_basic', label: 'client_secret_basic' },
                            { value: 'client_secret_post', label: 'client_secret_post' },
                          ]}
                        />
                        {tokenAuthMethod === 'client_secret_post' && (
                          <label className="check-row">
                            <input name="allow_no_pkce" type="checkbox" />
                            <span>
                              {t(
                                'Allow this confidential website to omit PKCE (legacy compatibility). Use only if the website cannot send S256.',
                                '允许此机密网站省略 PKCE（旧版兼容）。仅在网站无法发送 S256 时开启。',
                              )}
                            </span>
                          </label>
                        )}
                          <label className="check-row">
                            <input required type="checkbox" name="trusted" />
                            <span>
                              {t(
                                'Trust this first-party website to receive requested profile information without a consent prompt.',
                                '信任此一方网站，无需提示同意即可接收请求的个人资料。',
                              )}
                            </span>
                          </label>
                        </Form>
                      </div>
                    </ModalDialog>
                  </>
                )}

                {/* ---------- OPTIONAL: MCP AUTHORIZATION ---------- */}
                {section === 'mcp' && (
                  <McpAdmin
                    configuration={details.mcp}
                    members={details.members}
                    groups={details.groups}
                    active={project.state === 'active'}
                    zh={zh}
                    projectName={project.name}
                    modalReauth={renderModalReauth()}
                    onModalOpenChange={setRegisterMcpOpen}
                    change={changeProject}
                    changeSecret={(name, body) => changeSecret(project, name, body)}
                    register={(name, endpoint, body) =>
                      prepareDelivery(project, name, endpoint, body)
                    }
                  />
                )}

                {/* ---------- AUDIT LOG ---------- */}
                {section === 'audit' && (
                  <>
                    <div className="page-header">
                      <div className="page-header-copy">
                        <span className="page-eyebrow">
                          <span>{project.name}</span>
                          <span>·</span>
                          <StatusBadge tone={stateTone(project.state)}>
                            {stateLabel(project.state)}
                          </StatusBadge>
                        </span>
                        <h1>{t('Audit log', '审计日志')}</h1>
                        <p className="page-subtitle">
                          {t(
                            'Filter security-sensitive project events by prefix, outcome, UTC range, or correlation ID and export redacted JSON.',
                            '按动作前缀、结果、UTC 日期或关联 ID 筛选项目安全事件，并支持导出脱敏 JSON。',
                          )}
                        </p>
                      </div>
                    </div>
                    <AuditPanel key={project.id} path={path + '/audit'} zh={zh} />
                  </>
                )}
              </>
            )}
          </main>
        </div>
      )}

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
            zh={zh}
            title={
              !credential
                ? ''
                : 'links' in credential
                  ? t('Member invitation', '成员邀请')
                  : 'url' in credential
                    ? credential.recovery
                      ? t('Member password recovery', '成员密码恢复')
                      : t('Member invitation', '成员邀请')
                    : credential.kind === 'mcp-resource'
                      ? t('Resource introspection credentials', '资源自省凭据')
                      : credential.kind === 'mcp-client'
                        ? t('MCP client credentials', 'MCP 客户端凭据')
                        : t('Client credentials', '客户端凭据')
            }
            close={delivery.attempt.close}
            lose={loseDelivery}
          >
            {credential && (
              <>
                <div className="surface-inset">
                  <div className="kv-grid">
                    <div className="kv-item">
                      <span className="kv-label">{t('Project', '项目')}</span>
                      <strong className="kv-value">{delivery.project.name}</strong>
                    </div>
                    <div className="kv-item">
                      <span className="kv-label">{t('Login domain', '登录域名')}</span>
                      <span className="kv-value mono" style={{ fontSize: '0.84rem' }}>
                        {delivery.project.host}
                      </span>
                    </div>
                    <div
                      className="kv-item"
                      style={
                        'url' in credential || 'links' in credential
                          ? { gridColumn: '1 / -1' }
                          : undefined
                      }
                    >
                      <span className="kv-label">
                        {'url' in credential || 'links' in credential
                          ? t('Recipient', '收件人')
                          : credential.kind && credential.kind !== 'website'
                            ? t('Registration', '登记对象')
                            : t('Website', '网站')}
                      </span>
                      <strong className="kv-value">{delivery.target}</strong>
                    </div>
                    {'url' in credential && credential.recovery && (
                      <div className="kv-item">
                        <span className="kv-label">{t('Recovery mode', '恢复模式')}</span>
                        <span className="kv-value">
                          {credential.revoke_passkeys
                            ? t(
                                'Existing passkeys and sessions were revoked immediately.',
                                '已立即吊销现有通行密钥及会话。',
                              )
                            : t(
                                'Existing passkeys were kept. Sessions will end when the password is reset.',
                                '已保留现有通行密钥。会话将在重设密码时结束。',
                              )}
                        </span>
                      </div>
                    )}
                    {delivery.groups && delivery.groups.length > 0 && (
                      <div className="kv-item">
                        <span className="kv-label">{t('Initial groups', '初始用户组')}</span>
                        <div className="tag-list">
                          {delivery.groups.map(g => (
                            <span className="tag" key={g}>
                              {g}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                    {'id' in credential && (
                      <div className="kv-item">
                        <span className="kv-label">
                          {credential.kind === 'mcp-resource'
                            ? t('Resource ID', '资源 ID')
                            : t('Client ID', '客户端 ID')}
                        </span>
                        <code className="kv-value">{credential.id}</code>
                      </div>
                    )}
                    {'id' in credential && credential.token_endpoint_auth_method && (
                      <div className="kv-item">
                        <span className="kv-label">
                          {t('Token authentication method', '令牌认证方式')}
                        </span>
                        <code
                          className="kv-value"
                          data-token-authentication={credential.token_endpoint_auth_method}
                        >
                          {credential.token_endpoint_auth_method}
                        </code>
                      </div>
                    )}
                  </div>
                </div>

                {'links' in credential ? (
                  <div className="form-stack">
                    <p className="field-help">
                      {t(
                        'Send each single-use link privately to its intended recipient. Copy it now.',
                        '请将各单次链接私下发给对应收件人，并立即复制。',
                      )}
                    </p>
                    {credential.links.map(link => (
                      <CopyValueField
                        key={link.email}
                        zh={zh}
                        label={
                          credential.links.length === 1
                            ? t('Invitation link', '邀请链接')
                            : `${t('Invitation link for', '邀请链接收件人')} ${link.email}`
                        }
                        value={link.url}
                        help={`${t('Expires', '过期时间')} ${new Date(link.expires_at).toLocaleString(
                          zh ? 'zh-CN' : 'en',
                        )}`}
                      />
                    ))}
                  </div>
                ) : 'url' in credential ? (
                  <CopyValueField
                    zh={zh}
                    label={
                      credential.recovery
                        ? t('Recovery link', '恢复链接')
                        : t('Invitation link', '邀请链接')
                    }
                    value={credential.url}
                    help={
                      credential.recovery
                        ? t(
                            'Send this single-use link privately. It expires in 30 minutes.',
                            '请私下发送此单次链接，有效期为 30 分钟。',
                          )
                        : t(
                            'Send this single-use link privately. It expires in seven days.',
                            '请私下发送此单次链接，有效期为七天。',
                          )
                    }
                  />
                ) : (
                  <>
                    {credential.previous_secret_expires_at && (
                      <Callout tone="info">
                        {t('Previous secret expires', '旧密钥到期时间')}{' '}
                        <time dateTime={credential.previous_secret_expires_at}>
                          {new Date(credential.previous_secret_expires_at).toLocaleString(
                            zh ? 'zh-CN' : 'en',
                            { dateStyle: 'medium', timeStyle: 'long' },
                          )}
                        </time>
                      </Callout>
                    )}
                    <CopyValueField
                      zh={zh}
                      label={
                        credential.kind === 'mcp-resource'
                          ? t('Resource secret', '资源密钥')
                          : credential.kind === 'mcp-client'
                            ? t('MCP client secret', 'MCP 客户端密钥')
                            : t('Client secret', '客户端密钥')
                      }
                      value={credential.secret}
                      help={t(
                        'Copy this secret now. It is shown once.',
                        '请立即复制此密钥。它仅显示一次。',
                      )}
                    />
                  </>
                )}
              </>
            )}
          </ReviewedDelivery>
        )}
    </>
  );
}

const entry = location.pathname;
createRoot(document.getElementById('root')!).render(
  entry === '/console/invite' || entry === '/console/recovery' ? (
    <AdministratorLink recovery={entry === '/console/recovery'} />
  ) : (
    <Console />
  ),
);
