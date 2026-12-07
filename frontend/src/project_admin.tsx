import { cardFromHash, currentAppsTab, retainCards, toggleCard, type AppsTab, type CardTarget } from './card_navigation';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useI18n } from './i18n/context';
import { StepUpReauthDialog } from './reauth';
import { AuditPanel } from './audit';
import type { RevealSecret, SecretChange } from './secret_rotation';
import { applySecretChangeToDetails, type SecretChangeResult } from './secret_field_state';
import type { ApplicationRegister } from './applications';
import { useReviewedDelivery } from './delivery_state';
import { MembersSection } from './project_admin_members';
import { GroupsSection } from './project_admin_groups';
import { ApplicationsSection } from './project_admin_applications';
import { ApplicationResourceDialogs, ResourcesSection } from './project_admin_resources';
import { ProjectAdminDeliveryModal, useProjectAdminDelivery } from './project_admin_delivery';
import {
  buildWorkspaceIndex, type ApplicationDialog, type ChangeProject, type Details,
  type PendingDelivery, type ResourceDialog, type Section,
} from './project_admin_types';
import {
  api, ApiError, Callout, CopyValueField, Field, Form, Icon, type IconName, shouldRefreshAfterWrite,
  useStepUpReauth, Topbar,
} from './shared';

const base = '/api/project';
const path = base + '/admin';
const FOCUS_REFRESH_COOLDOWN_MS = 1_000;

const sectionStorageKey = 'signstead.project_admin.section';
const sections = new Set<Section>(['overview', 'applications', 'resources', 'members', 'groups', 'audit']);

function readStoredSection(sessionId: string): Section {
  try {
    const stored = JSON.parse(sessionStorage.getItem(sectionStorageKey) ?? 'null');
    if (stored?.sessionId === sessionId && sections.has(stored.section)) return stored.section;
    sessionStorage.removeItem(sectionStorageKey);
  } catch {}
  return 'overview';
}

function clearStoredSection() {
  try { sessionStorage.removeItem(sectionStorageKey); } catch {}
}

export default function ProjectAdmin({ initialWorkspace }: { initialWorkspace?: Promise<Details> }) {
  const { t, formatError, formatPlural } = useI18n();
  const [details, setDetails] = useState<Details>();
  const [error, setError] = useState<unknown>();
  const [accessLost, setAccessLost] = useState(false);
  const [section, setSection] = useState<Section>('overview');
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented) setMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);
  const reauth = useStepUpReauth(details?.current_session_id);
  const reauthOpenRef = useRef(reauth.open);
  const pumpRef = useRef<(() => void) | undefined>(undefined);
  useEffect(() => {
    reauthOpenRef.current = reauth.open;
    if (!reauth.open) pumpRef.current?.();
  }, [reauth.open]);
  const { delivery, setDelivery, beginDelivery, closeDelivery } = useReviewedDelivery<PendingDelivery>();
  const workspaceVersion = useRef(0);
  const loadedSession = useRef<string | undefined>(undefined);
  const [appDialog, setAppDialog] = useState<ApplicationDialog>();
  const [resourceDialog, setResourceDialog] = useState<ResourceDialog>();
  const [expandedApps, setExpandedApps] = useState(() => new Set<string>());
  const [expandedResources, setExpandedResources] = useState(() => new Set<string>());
  const [appsTab, setAppsTab] = useState<AppsTab>('applications');
  const [focusTarget, setFocusTarget] = useState<CardTarget>();
  const manualApplications = useMemo(() => details?.applications.filter(application => !application.dynamic) ?? [], [details?.applications]);
  const dynamicConnectors = useMemo(() => details?.applications.filter(application => application.dynamic) ?? [], [details?.applications]);
  const selectedAppsTab = currentAppsTab(appsTab, dynamicConnectors.length);

  const resetCards = useCallback(() => {
    setExpandedApps(new Set());
    setExpandedResources(new Set());
    setAppsTab('applications');
    setFocusTarget(undefined);
  }, []);

  const openCard = useCallback((target: CardTarget, tab?: AppsTab) => {
    const setExpanded = target.section === 'applications' ? setExpandedApps : setExpandedResources;
    setExpanded(cards => new Set(cards).add(target.id));
    if (tab) setAppsTab(tab);
    setSection(target.section);
    setFocusTarget(target);
  }, []);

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
  const sessionId = details?.current_session_id;
  useEffect(() => {
    if (!sessionId) return;
    try {
      sessionStorage.setItem(sectionStorageKey, JSON.stringify({ sessionId, section }));
    } catch {}
  }, [sessionId, section]);
  const email = details?.email;
  const accountId = details?.current_account_id;
  const { cancel: cancelReauth, withReauth } = reauth;
  const projectId = useRef(project?.id);
  projectId.current = project?.id;
  useEffect(() => {
    cancelReauth();
  }, [project?.id, cancelReauth]);
  useEffect(resetCards, [project?.id, resetCards]);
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
  }, [project?.id, openCard]);

  const index = useMemo(() => buildWorkspaceIndex(details), [details]);

  const loseAccess = useCallback(() => {
    clearStoredSection();
    workspaceVersion.current++;
    cancelReauth();
    loadedSession.current = undefined;
    closeDelivery();
    resetCards();
    setDetails(undefined);
    setAccessLost(true);
  }, [cancelReauth, closeDelivery, resetCards]);

  const load = useCallback(async (notice?: ApiError, initial?: Promise<Details>) => {
    const version = ++workspaceVersion.current;
    const isCurrent = () => version === workspaceVersion.current;
    try {
      const result = await (initial ?? api<Details>(path + '/workspace', undefined, { isCurrent }));
      if (!isCurrent()) return;
      if (loadedSession.current && loadedSession.current !== result.current_session_id) {
        loseAccess();
        return;
      }
      if (!loadedSession.current) setSection(cardFromHash(location.hash)?.section ?? readStoredSection(result.current_session_id));
      loadedSession.current = result.current_session_id;
      setDetails(result);
      setError(notice);
    } catch (err) {
      if (!isCurrent()) return;
      if (err instanceof ApiError && [401, 403].includes(err.status)) {
        if (loadedSession.current) loseAccess();
        else {
          clearStoredSection();
          location.replace(err.status === 401 ? '/login?next=/admin' : '/account');
        }
      } else setError(err);
    }
  }, [loseAccess]);

  useEffect(() => {
    const auth = (event: Event) => {
      const { base: scope, code } = (event as CustomEvent<{ base: string; code: string }>).detail;
      if (scope !== base) return;
      if (loadedSession.current && (code === 'authentication_required' || code === 'access_denied')) loseAccess();
    };
    let lastFocus = -Infinity;
    let needsRefresh = false;
    let cooldownTimer: ReturnType<typeof setTimeout> | undefined;
    let pending: Promise<void> | undefined;
    let unmounted = false;
    const pump = () => {
      clearTimeout(cooldownTimer);
      cooldownTimer = undefined;
      if (!needsRefresh || !loadedSession.current || document.hidden || reauthOpenRef.current || pending) return;
      const elapsed = performance.now() - lastFocus;
      if (elapsed < FOCUS_REFRESH_COOLDOWN_MS) {
        cooldownTimer = setTimeout(pump, FOCUS_REFRESH_COOLDOWN_MS - elapsed);
        return;
      }
      needsRefresh = false;
      lastFocus = performance.now();
      const request = load();
      pending = request;
      void request.finally(() => {
        if (pending === request) pending = undefined;
        if (!unmounted) pump();
      });
    };
    const refresh = () => {
      if (!loadedSession.current || document.hidden) return;
      needsRefresh = true;
      pump();
    };
    pumpRef.current = pump;
    window.addEventListener('signstead-auth', auth);
    window.addEventListener('focus', refresh);
    document.addEventListener('visibilitychange', refresh);
    void load(undefined, initialWorkspace);
    return () => {
      unmounted = true;
      clearTimeout(cooldownTimer);
      pumpRef.current = undefined;
      workspaceVersion.current++;
      window.removeEventListener('signstead-auth', auth);
      window.removeEventListener('focus', refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [initialWorkspace, load, loseAccess]);

  const loseDelivery = useCallback((err: unknown) => {
    closeDelivery();
    setError(err);
    void load();
  }, [closeDelivery, load]);

  const changeProject = useCallback<ChangeProject>(async <T = void,>(action: string, body: unknown, method?: 'PATCH' | 'DELETE',
    options?: { expectedStatus?: number; onSuccess?: (result: T) => void },
  ): Promise<T> => {
    const targetPath = path + action;
    const payload = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
    try {
      const result = await withReauth(
        ({ sessionId, isCurrent }) => api<T>(targetPath, payload, {
          method, expectedStatus: options?.expectedStatus, deliverySession: sessionId, isCurrent,
        }),
        { sessionId, isValid: () =>
          loadedSession.current === sessionId && projectId.current === project?.id },
      );
      options?.onSuccess?.(result);
      // A self-demotion invalidates this session and navigates to the account page.
      if (!(action === '/member/role' && (body as { id: string }).id === accountId)) {
        void load();
      }
      return result;
    } catch (err) {
      if (err instanceof ApiError && ['secret_rotation_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      } else if (shouldRefreshAfterWrite(err)) void load();
      throw err;
    }
  }, [withReauth, sessionId, project?.id, accountId, load]);

  const isCurrentWorkspace = useCallback((session: string, id: string) =>
    loadedSession.current === session && projectId.current === id, []);
  const prepareDelivery = useProjectAdminDelivery({
    email, sessionId, withReauth, beginDelivery, closeDelivery, setDelivery, load, isCurrentWorkspace,
  });

  const currentSection = useRef(section);
  currentSection.current = section;
  const registerApplication = useCallback<ApplicationRegister>(async (action, body) => {
    const { id } = await changeProject<{ id: string }>(action, body);
    if (action === '/resources') {
      openCard({ section: 'resources', id });
    } else if (currentSection.current === 'applications') {
      openCard({ section: 'applications', id }, 'applications');
    } else {
      setExpandedApps(cards => new Set(cards).add(id));
    }
  }, [changeProject, openCard]);

  const changeSecret = useCallback(async (body: SecretChange) => {
    await changeProject<SecretChangeResult | undefined>('/secrets', body, undefined, {
      expectedStatus: body.operation === 'revoke_previous' ? 204 : undefined,
      onSuccess: result => setDetails(current => current && ({
        ...current, ...applySecretChangeToDetails(current, body, result),
      })),
    });
  }, [changeProject]);

  const revealSecret = useCallback<RevealSecret>(async (body, isFieldCurrent) => {
    try {
      const result = await withReauth(
        ({ sessionId, isCurrent }) => api<{ secret: string }>(path + '/secrets/reveal', body, {
          deliverySession: sessionId, isCurrent,
        }),
        { sessionId, isValid: () => isFieldCurrent() &&
          loadedSession.current === sessionId && projectId.current === project?.id },
      );
      return result.secret;
    } catch (err) {
      if (isFieldCurrent() && err instanceof ApiError && ['secret_rotation_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      }
      throw err;
    }
  }, [withReauth, sessionId, project?.id, load]);

  const toggleApplication = useCallback((id: string) => setExpandedApps(cards => toggleCard(cards, id)), []);
  const toggleResource = useCallback((id: string) => setExpandedResources(cards => toggleCard(cards, id)), []);
  const selectAppsTab = useCallback((tab: AppsTab) => {
    setAppsTab(tab);
    setFocusTarget(undefined);
  }, []);
  const createResource = useCallback(() => {
    setAppDialog(undefined);
    setSection('resources');
    setResourceDialog({ kind: 'add' });
  }, []);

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
              <div className="stat-card"><span className="stat-label">{t('projectAdminDirectory')}</span><strong className="stat-value">{index.activeAdminCount}</strong></div>
            </div>
            <section className="card"><div className="card-body">
              <CopyValueField label={t('issuerURL')} value={project.issuer} />
              <CopyValueField label={t('oidcDiscoveryURL')} value={project.issuer + '/.well-known/openid-configuration'} />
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
          <MembersSection key={details.current_session_id} details={details} index={index} active={section === 'members'}
            changeProject={changeProject} deliver={prepareDelivery} />
          {section === 'groups' && <GroupsSection details={details} index={index} changeProject={changeProject} />}
          {section === 'applications' && <ApplicationsSection details={details} index={index}
            manualApplications={manualApplications} dynamicConnectors={dynamicConnectors} selectedAppsTab={selectedAppsTab}
            onTab={selectAppsTab} expandedApps={expandedApps} toggleApplication={toggleApplication}
            setAppDialog={setAppDialog} openCard={openCard} changeProject={changeProject}
            changeSecret={changeSecret} revealSecret={revealSecret} />}
          {section === 'resources' && <ResourcesSection details={details} index={index}
            expandedResources={expandedResources} toggleResource={toggleResource} changeProject={changeProject}
            changeSecret={changeSecret} revealSecret={revealSecret} setAppDialog={setAppDialog} setResourceDialog={setResourceDialog} />}
          <ApplicationResourceDialogs resources={details.resources} appDialog={appDialog} resourceDialog={resourceDialog}
            setAppDialog={setAppDialog} setResourceDialog={setResourceDialog} createResource={createResource}
            changeProject={changeProject} registerApplication={registerApplication} />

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
      <ProjectAdminDeliveryModal details={details} delivery={delivery} loseDelivery={loseDelivery} />
      <StepUpReauthDialog key={reauth.generation} open={reauth.open} hasPasskeys={details.has_passkeys} base={base} sessionId={reauth.sessionId}
        canSubmit={() => reauth.isActive(reauth.generation)}
        onDone={() => reauth.complete(reauth.generation)} onCancel={() => reauth.cancel(reauth.generation)} />
    </>
  );
}
