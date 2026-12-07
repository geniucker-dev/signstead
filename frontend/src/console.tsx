import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { useReviewedDelivery, type DeliveryAttempt, type DeliverySession } from './delivery_state';
import type { DomainProject, DomainRecord } from './console_domains';
import type { ClientType } from './applications';
import { I18nProvider, preloadInitialLocale, useI18n } from './i18n/context';
import { hasPasskeySupport, isPasskeyPreferred, PasskeyLogin, useConditionalPasskeyLogin } from './passkeys';
import {
  api, ApiError, Callout, CopyValueField, EmptyState, Field, Form, Icon, init,
  PasswordField, ReauthCancelledError, shouldRefreshAfterWrite, StatusBadge, Topbar, useLinkToken, useStepUpReauth, type WithReauth,
} from './shared';

type Project = DomainProject & { active_admin_count: number; needs_admin_bootstrap: boolean };
type Listing = DeliverySession & { projects: Project[]; hosts: string[]; has_passkeys?: boolean };
type ProjectAdmin = { id: string; email: string; disabled: boolean };
type AdminInvite = { id: string; email: string; role: 'admin'; expires_at: string; purpose: 'bootstrap' | 'emergency' };
type AdminLink = { url: string; email?: string; expires_at?: string; recovery?: boolean; revoke_passkeys?: boolean };
type Details = {
  project: DomainProject;
  domain_record: DomainRecord | null;
  admins: ProjectAdmin[];
  pending_admin_invites: AdminInvite[];
  summary: {
    application_count: number; resource_count: number; member_count: number; active_admin_count: number; group_count: number;
    resources: { id: string; name: string; uri: string; enabled: boolean }[];
    applications: { id: string; name: string; enabled: boolean; client_type: ClientType; capabilities: ('oidc' | 'api')[] }[];
  };
};
type Delivery = { attempt: DeliveryAttempt; session: DeliverySession; project: string; name: string; link?: AdminLink };
type Page = 'projects' | 'administrators' | 'events' | 'security';

type StoredView = {
  sessionId: string;
  page: 'projects' | 'administrators';
  selected?: string;
  tab?: 'overview' | 'audit';
};

const viewStorageKey = 'signstead.console.view';

function clearStoredView() {
  try { sessionStorage.removeItem(viewStorageKey); } catch {}
}

function readStoredView(sessionId: string): StoredView | undefined {
  try {
    const stored = JSON.parse(sessionStorage.getItem(viewStorageKey) ?? 'null');
    if (stored?.sessionId === sessionId && (stored.page === 'projects' || stored.page === 'administrators')) {
      return stored;
    }
  } catch {}
  clearStoredView();
}

preloadInitialLocale();
const base = '/api/console';
const entry = location.pathname;
const claimPage = entry === '/console/claim';
const linkPage = entry === '/console/invite' || entry === '/console/recovery';
const AuditPanel = lazy(() => import('./audit').then(module => ({ default: module.AuditPanel })));
const AdministratorLink = lazy(() => import('./console_administrators').then(module => ({ default: module.AdministratorLink })));
const Administrators = lazy(() => import('./console_administrators').then(module => ({ default: module.Administrators })));
const ReviewedDelivery = lazy(() => import('./console_delivery').then(module => ({ default: module.ReviewedDelivery })));
const loadDomains = () => import('./console_domains');
const DomainPanel = lazy(() => loadDomains().then(module => ({ default: module.DomainPanel })));
const SingleLoginDomainField = lazy(() => loadDomains().then(module => ({ default: module.SingleLoginDomainField })));
const ModalDialog = lazy(() => import('./dialog').then(module => ({ default: module.ModalDialog })));
const StepUpReauthDialog = lazy(() => import('./reauth').then(module => ({ default: module.StepUpReauthDialog })));
const AccountSecurity = lazy(() => import('./account_security'));

void init(base + '/csrf').catch(() => {});
const initialListing = linkPage ? undefined : api<Listing>(base + '/projects');
void initialListing?.catch(() => {});

function Loading() {
  const { t } = useI18n();
  return <p role="status">{t('loading')}</p>;
}

function InitialAdminFields({ enabled, email, onToggle, onEmail }: {
  enabled: boolean; email: string; onToggle: (value: boolean) => void; onEmail: (value: string) => void;
}) {
  const { t } = useI18n();
  return <div className="surface-inset form-stack">
    <label className="check-row">
      <input type="checkbox" checked={enabled} onChange={event => onToggle(event.target.checked)} />
      <span>{t('issueInitialProjectAdminInvite')}</span>
    </label>
    {enabled && <Field name="first-admin-email" type="email" label={t('administratorEmail')}
      value={email} onChange={onEmail} />}
  </div>;
}

function Console() {
  const { formatDateTime, formatError, t } = useI18n();
  const claimToken = useLinkToken();
  const [page, setPage] = useState<Page>(entry === '/console/events' ? 'events' : entry === '/console/security' ? 'security' : 'projects');
  const [listing, setListing] = useState<Listing>();
  const [details, setDetails] = useState<Details>();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented) setMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);
  const [selected, setSelected] = useState('');
  const selectedRef = useRef('');
  const detailsVersion = useRef(0);
  const [tab, setTab] = useState<'overview' | 'audit'>('overview');
  const [create, setCreate] = useState(false);
  const [createHost, setCreateHost] = useState('');
  const [handoff, setHandoff] = useState<'invite' | ProjectAdmin>();
  const [initialEnabled, setInitialEnabled] = useState(true);
  const draftInitialAdmin = useRef(new Map<string, { enabled: boolean; email: string }>());
  const [initialEmail, setInitialEmail] = useState('');
  const previousEmail = useRef<string | undefined>(undefined);
  const reauth = useStepUpReauth(listing?.current_session_id);
  const { delivery, setDelivery, deliveryBusy, beginDelivery, closeDelivery, isDeliveryBusy } = useReviewedDelivery<Delivery>();
  const createRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const inviteRequest = useRef<{ fingerprint: string; id: string } | undefined>(undefined);
  const sessionId = useRef<string | undefined>(undefined);
  const listingVersion = useRef(0);
  const writeScope = useRef(0);

  const path = base + '/projects/' + selected;
  const project = details?.project;
  const active = project?.state === 'active';
  const needsAdmin = active && details?.summary.active_admin_count === 0;
  const pendingBootstrap = details?.pending_admin_invites.some(invite => invite.purpose === 'bootstrap');

  function selectProject(id: string) {
    if (id !== selectedRef.current) {
      writeScope.current++;
      reauth.cancel();
    }
    selectedRef.current = id;
    detailsVersion.current++;
    setSelected(id);
    const preference = draftInitialAdmin.current.get(id);
    setInitialEnabled(preference?.enabled ?? true);
    setInitialEmail(preference?.email ?? previousEmail.current ?? '');
    setDetails(undefined);
    setMenuOpen(false);
    setTab('overview');
    setError(undefined);
  }

  async function refreshListing(initial?: Promise<Listing>) {
    const version = ++listingVersion.current;
    const isCurrent = () => version === listingVersion.current;
    const value = await (initial ?? api<Listing>(base + '/projects', undefined, { isCurrent })).catch(err => {
      if (isCurrent() && err instanceof ApiError && (err.status === 401 || err.status === 403)) clearStoredView();
      throw err;
    });
    if (!isCurrent()) return;
    if (previousEmail.current !== value.email) {
      previousEmail.current = value.email;
      setInitialEmail(value.email);
    }
    if (!sessionId.current && entry === '/console') {
      const stored = readStoredView(value.current_session_id);
      if (stored?.page === 'administrators') {
        setPage('administrators');
      } else if (typeof stored?.selected === 'string' && value.projects.some(project => project.id === stored.selected)) {
        selectProject(stored.selected);
        if (stored.tab === 'audit') setTab('audit');
      }
    } else if (sessionId.current && sessionId.current !== value.current_session_id) {
      clearStoredView();
      setPage(current => current === 'administrators' ? 'projects' : current);
      reauth.cancel();
      draftInitialAdmin.current.clear();
      closeDelivery();
      selectProject('');
      setHandoff(undefined);
      setCreate(false);
    }
    if (selectedRef.current && !value.projects.some(project => project.id === selectedRef.current)) {
      selectProject('');
    }
    sessionId.current = value.current_session_id;
    setListing(value);
  }

  async function refreshDetails(id = selectedRef.current) {
    if (!id || id !== selectedRef.current) return;
    const version = ++detailsVersion.current;
    const isCurrent = () => version === detailsVersion.current && id === selectedRef.current;
    try {
      const value = await api<Details>(base + '/projects/' + id, undefined, { isCurrent });
      if (isCurrent()) setDetails(value);
    } catch (err) {
      if (isCurrent()) {
        setDetails(undefined);
        setError(err);
      }
    }
  }

  useEffect(() => {
    const auth = (event: Event) => {
      const { base: scope, code } = (event as CustomEvent<{ base: string; code: string }>).detail;
      if (scope !== base) return;
      if (code === 'authentication_required' || code === 'access_denied') {
        clearStoredView();
        setPage(current => current === 'administrators' ? 'projects' : current);
        reauth.cancel();
        listingVersion.current++;
        sessionId.current = undefined;
        draftInitialAdmin.current.clear();
        closeDelivery();
        selectProject('');
        setListing(undefined);
        setHandoff(undefined);
        setCreate(false);
      }
    };
    let lastFocus: { id: string; time: number } | undefined;
    let pending: { id: string } | undefined;
    const focus = () => {
      const id = selectedRef.current;
      const now = performance.now();
      if (!id || document.hidden || pending?.id === id || (lastFocus?.id === id && now - lastFocus.time < 150)) return;
      lastFocus = { id, time: now };
      const request = { id };
      pending = request;
      void refreshDetails(id).finally(() => { if (pending === request) pending = undefined; });
    };
    const resetFocus = () => { lastFocus = undefined; pending = undefined; };
    window.addEventListener('signstead-auth', auth);
    window.addEventListener('focus', focus);
    window.addEventListener('blur', resetFocus);
    void refreshListing(initialListing)
      .catch(err => { if (!(err instanceof ApiError && err.status === 401)) setError(err); })
      .finally(() => setReady(true));
    return () => {
      window.removeEventListener('signstead-auth', auth);
      window.removeEventListener('focus', focus);
      window.removeEventListener('blur', resetFocus);
    };
  }, []);

  const listingSessionId = listing?.current_session_id;
  useEffect(() => {
    if (!listingSessionId || sessionId.current !== listingSessionId) return;
    if (page === 'events' || page === 'security') {
      clearStoredView();
      return;
    }
    const view: StoredView = { sessionId: listingSessionId, page, selected, tab };
    try {
      sessionStorage.setItem(viewStorageKey, JSON.stringify(view));
    } catch {}
  }, [listingSessionId, page, selected, tab]);

  useEffect(() => {
    if (selected) void refreshDetails(selected);
  }, [selected]);

  function inviteId(fingerprint: string) {
    if (inviteRequest.current?.fingerprint !== fingerprint) {
      inviteRequest.current = { fingerprint, id: crypto.randomUUID() };
    }
    return inviteRequest.current.id;
  }

  const withReauth: WithReauth = (run, options) => {
    const expectedSession = options?.sessionId ?? listing?.current_session_id;
    const scope = writeScope.current;
    return reauth.withReauth(run, {
      ...options,
      sessionId: expectedSession,
      isValid: () => sessionId.current === expectedSession && writeScope.current === scope &&
        (options?.isValid?.() ?? true),
    });
  };

  function runWrite<T>(endpoint: string, body: unknown, returnRepresentation = false) {
    const payload = JSON.parse(JSON.stringify(body));
    return withReauth(({ sessionId, isCurrent }) =>
      api<T>(endpoint, payload, { deliverySession: sessionId, isCurrent, returnRepresentation }));
  }

  async function deliver<T>(
    endpoint: string, body: unknown, name: string, projectId: string,
    linkFrom: (result: T) => AdminLink | null,
  ) {
    if (!listing) throw new ApiError(401, 'authentication_required');
    const payload = JSON.parse(JSON.stringify(body));
    const session = { email: listing.email, current_session_id: listing.current_session_id };
    let discarded = false;
    try {
      return await withReauth(async ({ sessionId, isCurrent }) => {
        const attempt = beginDelivery();
        if (!attempt) throw new ApiError(409, 'security_session_changed');
        const pending = { attempt, session, project: projectId, name };
        setDelivery(pending);
        try {
          const result = await api<T>(endpoint, payload, {
            deliverySession: sessionId, isCurrent: () => attempt.isCurrent() && isCurrent(),
          });
          if (!attempt.isCurrent()) throw new ReauthCancelledError();
          if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
          const link = linkFrom(result);
          if (link) setDelivery({ ...pending, link });
          else attempt.close();
          return result;
        } catch (err) {
          if (!attempt.isCurrent()) {
            discarded = true;
            throw new ReauthCancelledError();
          }
          attempt.close();
          throw err;
        }
      }, { sessionId: session.current_session_id, isValid: () => !discarded });
    } catch (err) {
      if (err instanceof ApiError && err.message === 'security_session_changed') void refreshListing().catch(setError);
      throw err;
    }
  }

  type Activation = { id: string; first_admin_invite?: AdminLink | null };
  async function activate(endpoint: string, body: object, name: string, id: string) {
    if (!initialEnabled) return runWrite<Activation | undefined>(endpoint, body);
    const email = initialEmail.trim();
    if (!email) throw new ApiError(400, 'invalid_email');
    const first_admin = { email, request_id: inviteId(JSON.stringify([endpoint, id, email])) };
    return deliver<Activation>(endpoint, { ...body, first_admin }, name, id, result => result.first_admin_invite ?? null);
  }

  function refresh() {
    void refreshListing().catch(setError);
    void refreshDetails();
  }

  async function changeProject<T = void>(action: string, body: unknown): Promise<T> {
    try {
      const result = action === '/activate' && project?.state === 'draft'
        ? await activate(path + action, body as object, project.name, project.id)
        : await runWrite<T>(path + action, body);
      if (action === '/draft/cancel') selectProject('');
      refresh();
      return result as T;
    } catch (err) {
      if (shouldRefreshAfterWrite(err)) refresh();
      throw err;
    }
  }

  async function changeProjectLifecycle(action: string, body: unknown) {
    setError(undefined);
    try {
      await changeProject(action, body);
    } catch (err) {
      // Refreshing the project can replace the form before it renders a status conflict.
      if (!(err instanceof ApiError) || err.message !== 'project_state_changed') throw err;
      setError(err);
    }
  }

  async function prepareDraft(name: string, host: string, updateProposal: boolean) {
    if (!project) return;
    if (updateProposal && (name !== project.name || host !== (project.candidate_host ?? ''))) {
      const { domain_revision } = await runWrite<{ domain_revision: string }>(
        path + '/domain/proposal', { name, host }, true,
      );
      if (selectedRef.current !== project.id) return;
      return domain_revision;
    }
    return project.domain_revision;
  }

  async function bindDraft(name: string, host: string) {
    try {
      const revision = await prepareDraft(name, host, true);
      if (!revision || !project) return;
      await activate(path + '/domain/bind', { host, revision }, name, project.id);
      refresh();
    } catch (err) {
      if (shouldRefreshAfterWrite(err)) refresh();
      throw err;
    }
  }

  async function reserveDraft(name: string, host: string, operation: 'start' | 'replace') {
    const revision = await prepareDraft(name, host, operation === 'start' && !project?.domain_live);
    if (revision) await changeProject('/domain/reserve', { host, revision, operation });
  }

  const stateLabel = (state: DomainProject['state']) => t(state === 'active' ? 'active'
    : state === 'draft' ? 'draft' : state === 'suspended' ? 'paused' : 'retired');
  const stateTone = (state: DomainProject['state']) => state === 'active' ? 'success' : state === 'retired' ? 'neutral' : 'warning';

  const initialFields = <InitialAdminFields enabled={initialEnabled} email={initialEmail}
    onToggle={enabled => {
      setInitialEnabled(enabled);
      if (selected) draftInitialAdmin.current.set(selected, { enabled, email: initialEmail });
    }}
    onEmail={email => {
      setInitialEmail(email);
      if (selected) draftInitialAdmin.current.set(selected, { email, enabled: initialEnabled });
    }} />;

  const createForm = <Suspense fallback={<Loading />}><Form submit={t('createProject')} disabled={deliveryBusy}
    extraActions={<button type="submit" name="operation" value="draft" className="btn btn-secondary" disabled={deliveryBusy}>
      {t('saveAsDraftForDNSVerification')}
    </button>}
    action={async fields => {
      const name = fields.name.trim();
      const host = (fields.host ?? '').trim();
      if (fields.operation === 'draft') {
        const { id } = await runWrite<{ id: string }>(base + '/projects', { name, host });
        draftInitialAdmin.current.set(id, { enabled: initialEnabled, email: initialEmail });
        selectProject(id);
      } else {
        if (!host || !fields.confirm) throw new ApiError(400, 'domain_binding_confirmation_required');
        const fingerprint = JSON.stringify([name, host]);
        if (createRequest.current?.fingerprint !== fingerprint) {
          createRequest.current = { fingerprint, id: crypto.randomUUID() };
        }
        const request = createRequest.current.id;
        const result = await activate(base + '/projects/bind', { name, host, request_id: request }, name, request);
        selectProject(result?.id ?? request);
        createRequest.current = undefined;
      }
      setCreate(false);
      void refreshListing().catch(setError);
    }}>
    <Field name="name" label={t('projectName')} />
    <SingleLoginDomainField name="host" value={createHost} onChange={setCreateHost} preconfiguredHosts={listing?.hosts ?? []} />
    <label className="check-row"><input type="checkbox" name="confirm" />
      <span>{t('confirmOperatorBinding')}</span>
    </label>
    {initialFields}
  </Form></Suspense>;

  function navigate(next: Page) {
    if (isDeliveryBusy()) return;
    writeScope.current++;
    reauth.cancel();
    selectProject('');
    setPage(next);
    const href = next === 'events' ? '/console/events' : next === 'security' ? '/console/security' : '/console';
    history.replaceState(null, '', href);
    if (next === 'projects') void refreshListing().catch(setError);
  }

  const consoleHome = claimPage ? '/console' : entry;
  const passkeyPreferred = hasPasskeySupport() && isPasskeyPreferred();
  const [conditionalError, setConditionalError] = useState<unknown>();
  const completeLogin = () => location.assign(consoleHome);
  const conditional = useConditionalPasskeyLogin({
    base, enabled: ready && !listing && !claimPage, done: completeLogin,
    onError: error => setConditionalError(() => error),
  });

  return <>
    <Topbar auth={!listing} homeHref="/console" email={listing?.email} onToggleMobileMenu={listing ? () => setMenuOpen(!menuOpen) : undefined}
      mobileMenuOpen={menuOpen} rightSlot={listing && <Form variant="secondary" size="sm" submitIcon="logout"
        className="form-inline-action" disabled={deliveryBusy} submit={t('signOut')} action={async () => {
          await runWrite(base + '/logout', {});
          clearStoredView();
          location.assign('/console');
        }} />} />
    {!ready && <main className="auth-stage" role="status">{t('loading')}</main>}
      {ready && !listing && (
        <main className="auth-stage">
          <section className="auth-card">
            <div className="auth-header">
              <h1>
                {claimPage
                  ? t('createYourAdministratorAccount')
                  : t('signInToSignstead')}
              </h1>
              <p className="card-description">
                {claimPage
                  ? t('claimThisSignsteadInstallationWithYourFirstAdministratorAccountYou')
                  : t('instanceConsoleDescription')}
              </p>
            </div>

            {Boolean(error) && (
              <Callout tone="danger" role="alert">
                {formatError(error)}
              </Callout>
            )}

            {!claimPage && (
              <>
                <PasskeyLogin base={base} done={completeLogin} preferred={passkeyPreferred}
                  beforeAssert={conditional.abort} error={conditionalError}
                  onClearError={() => setConditionalError(undefined)} />
                {hasPasskeySupport() && (
                  <div className="or-divider">
                    <span>{t('orSignInWithPassword')}</span>
                  </div>
                )}
              </>
            )}

            <Form
              variant={!claimPage && passkeyPreferred ? 'secondary' : 'primary'}
              fullWidth
              submit={
                claimPage
                  ? t('claimInstanceCreateAdministrator')
                  : t('signIn')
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
                  setConditionalError(undefined);
                  await conditional.abort();
                  await api(base + '/login', fields);
                }
                location.assign(consoleHome);
              }}
            >
              <Field
                name="email"
                type="email"
                label={claimPage ? t('administratorEmail') : t('email')}
                autocomplete={claimPage ? 'username' : 'username webauthn'}
                onFocus={claimPage ? undefined : conditional.rearmOnFocus}
                placeholder="admin@example.org"
              />
              <PasswordField
                name="password"
                label={t('password')}
                autoComplete={claimPage ? 'new-password' : 'current-password'}
                minLength={claimPage ? 12 : undefined}
                showMinLengthHint={claimPage}
                placeholder={claimPage ? t('atLeast12Characters') : undefined}
              />
              {claimPage && (
                <PasswordField
                  name="confirm_password"
                  label={t('confirmPassword')}
                  autoComplete="new-password"
                  minLength={12}
                  placeholder={t('reEnterYourPassword')}
                />
              )}
            </Form>
          </section>
          <p className="auth-footer-note">
            {claimPage
              ? t('thisOneTimeClaimLinkIsClearedFromYourBrowser')
              : t('selfHostedIdentityWebsiteSignInConsole')}
          </p>
        </main>
      )}

    {listing && <div className="workspace">
      {menuOpen && <div className="sidebar-backdrop" aria-hidden="true" onClick={() => setMenuOpen(false)} />}
      <aside className={`sidebar${menuOpen ? ' is-open' : ''}`}>
        <nav className="sidebar-nav" aria-label={t('consoleNavigation')}>
          <div className="nav-section">
            <button className="nav-item" type="button" aria-current={page === 'projects' ? 'page' : undefined}
              onClick={() => navigate('projects')} disabled={deliveryBusy}><Icon name="folder" /> <span>{t('projects')}</span></button>
            <button className="nav-item" type="button" aria-current={page === 'administrators' ? 'page' : undefined}
              onClick={() => navigate('administrators')} disabled={deliveryBusy}><Icon name="shield" /> <span>{t('administrators')}</span></button>
            <button className="nav-item" type="button" aria-current={page === 'events' ? 'page' : undefined}
              onClick={() => navigate('events')} disabled={deliveryBusy}><Icon name="audit" /> <span>{t('instanceEvents')}</span></button>
            <button className="nav-item" type="button" aria-current={page === 'security' ? 'page' : undefined}
              onClick={() => navigate('security')} disabled={deliveryBusy}><Icon name="lock" /> <span>{t('accountSecurity')}</span></button>
          </div>
        </nav>
      </aside>
      <main className="workspace-main">
        {Boolean(error) && <Callout tone="danger" role="alert">{formatError(error)}</Callout>}
        {page === 'administrators' && <Suspense fallback={<Loading />}><Administrators session={listing} beginDelivery={beginDelivery} withReauth={withReauth} /></Suspense>}
        {page === 'events' && <><h1>{t('instanceEvents')}</h1><Suspense fallback={<Loading />}><AuditPanel path={base + '/audit'} /></Suspense></>}
        {page === 'security' && <Suspense fallback={<Loading />}><AccountSecurity base={base} onPasskeysChange={has_passkeys => setListing(current => current ? { ...current, has_passkeys } : current)} /></Suspense>}
        {page === 'projects' && !selected && <>
          <header className="page-header">
            <div className="page-header-copy"><h1>{t('projects')}</h1></div>
            {listing.projects.length > 0 && <button type="button" className="btn btn-primary" onClick={() => {
              setInitialEnabled(true); setInitialEmail(listing.email); setCreateHost(''); setCreate(true);
            }}><Icon name="plus" /> {t('newProject')}</button>}
          </header>
          {listing.projects.length ? <section className="card project-index">
            <ul className="item-list">{listing.projects.map(item => <li className="item-row" key={item.id}>
              <div className="item-row-main">
                <div className="item-row-title">
                  <button type="button" className="row-title-btn" onClick={() => selectProject(item.id)}>{item.name}</button>
                  <StatusBadge tone={stateTone(item.state)}>{stateLabel(item.state)}</StatusBadge>
                  {item.needs_admin_bootstrap && <StatusBadge tone="warning">{t('noActiveProjectAdmin')}</StatusBadge>}
                </div>
                <div className="item-row-meta"><code>{item.host ?? item.candidate_host ?? '—'}</code></div>
              </div>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => selectProject(item.id)}>
                {t('open')} <Icon name="chevron-right" />
              </button>
            </li>)}</ul>
          </section> : <>
            <EmptyState icon="folder" title={t('noProjectsYet')} description={t('createYourFirstProjectBelowToBindALoginDomain')} />
            <section className="card"><div className="card-header"><h2>{t('createProject')}</h2></div><div className="card-body">{createForm}</div></section>
          </>}
        </>}
        {page === 'projects' && selected && <>
          <div><button type="button" className="btn btn-ghost btn-sm" disabled={deliveryBusy} onClick={() => selectProject('')}>← {t('projects')}</button></div>
          {!details && !error && <p role="status">{t('loading')}</p>}
          {project && details && <>
            <header className="page-header">
              <div className="page-heading-status">
                <h1>{project.name}</h1>
                <StatusBadge tone={stateTone(project.state)}>{stateLabel(project.state)}</StatusBadge>
              </div>
              {active && details.summary.active_admin_count > 0 && <a className="btn btn-primary" href={project.issuer + '/admin'} target="_blank" rel="noreferrer">
                {t('openProjectAdmin')} <Icon name="external" /></a>}
            </header>
            <div className="tabs-bar" role="tablist" aria-label={t('project')}>
              <button type="button" className="tab-btn" role="tab" aria-selected={tab === 'overview'} onClick={() => setTab('overview')}>{t('infrastructureAndHandoff')}</button>
              <button type="button" className="tab-btn" role="tab" aria-selected={tab === 'audit'} onClick={() => setTab('audit')}>{t('auditLog')}</button>
            </div>
            {tab === 'audit' ? <Suspense fallback={<Loading />}><AuditPanel key={project.id} path={path + '/audit'} /></Suspense> : <>
              {needsAdmin && <Callout tone="warning" title={t('noActiveProjectAdmin')}>
                <p>{t(pendingBootstrap ? 'pendingBootstrapHelp' : 'noActiveProjectAdminHelp')}</p>
                <button className="btn btn-primary btn-sm" type="button" disabled={pendingBootstrap || deliveryBusy}
                  onClick={() => setHandoff('invite')}>{t('issueFirstProjectAdminInvite')}</button>
              </Callout>}
              {project.state === 'draft' && initialFields}
              <Suspense fallback={<Loading />}><DomainPanel key={project.id} project={project}
                change={changeProject} bindDraft={bindDraft} reserveDraft={reserveDraft}
                integrations={[...details.summary.applications, ...details.summary.resources]}
                preconfiguredHosts={listing.hosts}
                record={details.domain_record} refresh={refresh} /></Suspense>
              <section className="card">
                <div className="card-header">
                  <div className="card-header-copy"><h2>{t('adminEmergencyAccess')}</h2></div>
                  {active && <button className="btn btn-secondary btn-sm" type="button" disabled={deliveryBusy || pendingBootstrap}
                    onClick={() => setHandoff('invite')}>{t('inviteProjectAdmin')}</button>}
                </div>
                {(details.admins.length > 0 || details.pending_admin_invites.length > 0) && <ul className="item-list">
                  {details.admins.map(admin => <li className="item-row" key={admin.id}>
                    <div className="item-row-main"><div className="item-row-title">{admin.email}
                      <StatusBadge tone={admin.disabled ? 'danger' : 'success'}>{t(admin.disabled ? 'disabled' : 'active')}</StatusBadge></div></div>
                    {active && !admin.disabled && <button className="btn btn-secondary btn-sm" type="button" onClick={() => setHandoff(admin)}>
                      {t('emergencyPasswordRecovery')}</button>}
                  </li>)}
                  {details.pending_admin_invites.map(invite => <li className="item-row" key={invite.id}>
                    <div className="item-row-main"><div className="item-row-title">{invite.email} <StatusBadge tone="warning">{t('pending')}</StatusBadge></div>
                      <div className="item-row-meta">{t('expires')} <time dateTime={invite.expires_at}>{formatDateTime(invite.expires_at)}</time></div>
                    </div>
                    <Form variant="ghost-danger" size="sm" className="form-inline-action" submit={t('revokeInvitation')}
                      action={() => changeProject('/admin-invites/' + invite.id + '/revoke', {})} />
                  </li>)}
                </ul>}
              </section>
              <section className="card">
                <div className="card-header"><h2>{t('accessApplicationSummary')}</h2></div>
                <div className="card-body">
                  <div className="project-stat-grid">
                    {[
                      [t('applications'), details.summary.application_count], [t('apiResources'), details.summary.resource_count], [t('members'), details.summary.member_count],
                      [t('projectAdminDirectory'), details.summary.active_admin_count], [t('groups'), details.summary.group_count],
                    ].map(([label, count]) => <div className="stat-card" key={label}><span className="stat-label">{label}</span><strong className="stat-value">{count}</strong></div>)}
                  </div>
                  {details.summary.applications.length > 0 && <>
                    <h3>{t('applications')}</h3>
                    <ul className="item-list">{details.summary.applications.map(application => <li className="item-row" key={application.id}>
                      <div className="item-row-title">{application.name}
                        {application.capabilities.map(kind => <span className="tag" key={kind}>
                          {t(kind === 'api' ? 'apiClientBadge' : application.client_type === 'native_public' ? 'nativeApplication' : 'webClientBadge')}
                        </span>)}
                      </div>
                      <StatusBadge tone={application.enabled ? 'success' : 'neutral'}>{t(application.enabled ? 'enabled' : 'disabled')}</StatusBadge>
                    </li>)}</ul>
                  </>}
                  {details.summary.resources.length > 0 && <>
                    <h3>{t('apiResources')}</h3>
                    <ul className="item-list">{details.summary.resources.map(resource => <li className="item-row" key={resource.id}>
                      <div className="item-row-main">
                        <div className="item-row-title">{resource.name}</div>
                        <div className="item-row-meta mono">{resource.uri}</div>
                      </div>
                      <StatusBadge tone={resource.enabled ? 'success' : 'neutral'}>{t(resource.enabled ? 'enabled' : 'disabled')}</StatusBadge>
                    </li>)}</ul>
                  </>}
                </div>
              </section>
              {project.state !== 'retired' && (
                <section className="card card-danger">
                  <div className="card-header">
                    <div className="card-header-copy">
                      <h2>{t('lifecycleDangerZone')}</h2>
                      <p className="card-description">
                        {project.state === 'draft'
                          ? t('releaseThisDraftProjectAndFreeItsUnusedDomainCandidate')
                          : t('pauseTemporarilyToInterruptSignInOrPermanentlyRetireThis')}
                      </p>
                    </div>
                  </div>
                  <div className="card-body">
                    {project.state === 'active' && (
                      <div className="surface-inset">
                        <h3>{t('pauseLoginDomain')}</h3>
                        <p className="field-help">
                          {t('stopsMemberSignInAndImmediatelyRevokesSignsteadSessionsPending')}
                        </p>
                        <Form
                          variant="ghost-danger"
                          size="sm"
                          submit={t('pauseLoginDomain')}
                          action={() => changeProjectLifecycle('/domain/pause', {})}
                        >
                          <label className="check-row">
                            <input type="checkbox" required />
                            <span>
                              {t('pauseSignInAndRevokeProjectSessionsPendingInvitationsAnd')}
                            </span>
                          </label>
                        </Form>
                      </div>
                    )}

                    <div className="surface-inset">
                      <h3>
                        {project.state === 'draft'
                          ? t('releaseDraft')
                          : t('retireLoginDomain')}
                      </h3>
                      <p className="field-help">
                        {project.state === 'draft'
                          ? t('cancelsThisDraftProjectAndReleasesAnyUnusedHostname')
                          : t('retirementIsPermanentItRevokesSignsteadSessionsAndShutsDown')}
                      </p>
                      <Form
                        key={project.state}
                        variant="danger"
                        size="sm"
                        submit={
                          project.state === 'draft'
                            ? t('releaseDraft')
                            : t('permanentlyRetireProject')
                        }
                        action={() =>
                          project.state === 'draft'
                            ? changeProjectLifecycle('/draft/cancel', {})
                            : changeProjectLifecycle('/retire', { expected_state: project.state })
                        }
                      >
                        <label className="check-row">
                          <input required type="checkbox" />
                          <span>{t('confirmThisChange')}</span>
                        </label>
                      </Form>
                    </div>
                  </div>
                </section>
              )}
            </>}
          </>}
        </>}
      </main>
    </div>}
    <Suspense fallback={null}>
    {create && <ModalDialog open onClose={() => setCreate(false)} title={t('createProject')}>
      {createForm}
    </ModalDialog>}
    {handoff && <ModalDialog open onClose={() => setHandoff(undefined)}
      title={t(handoff === 'invite' ? 'inviteProjectAdmin' : 'emergencyPasswordRecovery')}>
      {handoff && project && <>
        <Form submit={t(handoff === 'invite' ? 'generateInvitationLinks' : 'generateRecoveryLink')} disabled={deliveryBusy}
          action={async fields => {
            if (handoff === 'invite') {
              const email = fields.email.trim();
              const request_id = inviteId(JSON.stringify([project.id, 'handoff', email]));
              await deliver<AdminLink & { already_issued?: boolean }>(path + '/admin-invites', { email, request_id },
                project.name, project.id, result => result.already_issued ? null : result);
              inviteRequest.current = undefined;
            } else {
              await deliver<AdminLink>(path + '/admin-recoveries', { user: handoff.id, revoke_passkeys: fields.revoke === 'on' },
                project.name, project.id, result => ({ ...result, email: handoff.email }));
            }
            setHandoff(undefined);
            refresh();
          }}>
          {handoff === 'invite' ? <Field name="email" type="email" label={t('administratorEmail')} initial={listing?.email} /> : <>
            <p>{handoff.email}</p>
            <label className="check-row"><input type="checkbox" name="revoke" /><span>{t('revokeExistingPasskeysAndSessionsNow')}</span></label>
          </>}
        </Form>
      </>}
    </ModalDialog>}
    </Suspense>
    <Suspense fallback={null}>
    {delivery && listing?.current_session_id === delivery.session.current_session_id && <ReviewedDelivery
      key={delivery.attempt.id} path={base + '/projects/' + delivery.project + '/delivery-status'}
      session={delivery.session} attempt={delivery.attempt} issued={Boolean(delivery.link)} requiresActive
      title={t(delivery.link?.recovery ? 'emergencyPasswordRecovery' : 'projectAdminInvitation')}
      close={delivery.attempt.close} lose={err => { delivery.attempt.close(); setError(err); }}>
      {delivery.link && <>
      <div className="surface-inset">{delivery.name}{delivery.link.email ? ' · ' + delivery.link.email : ''}</div>
      <CopyValueField label={t(delivery.link.recovery ? 'recoveryLink' : 'invitationLink')} value={delivery.link.url}
        help={delivery.link.expires_at ? t('expires') + ' ' + formatDateTime(delivery.link.expires_at) : undefined} />
      {!delivery.link.recovery && <a className="btn btn-primary" href={delivery.link.url} target="_blank" rel="noreferrer">
        {t('openActivationLink')} <Icon name="external" /></a>}
      </>}
    </ReviewedDelivery>}
    </Suspense>
    <Suspense fallback={null}>
    {reauth.open && <StepUpReauthDialog key={reauth.generation} open={reauth.open} hasPasskeys={listing?.has_passkeys} base={base} sessionId={reauth.sessionId}
      canSubmit={() => reauth.isActive(reauth.generation)}
      onDone={() => reauth.complete(reauth.generation)} onCancel={() => reauth.cancel(reauth.generation)} />}
    </Suspense>
  </>;
}

createRoot(document.getElementById('root')!).render(
  <I18nProvider>{linkPage
    ? <Suspense fallback={<Loading />}><AdministratorLink recovery={entry === '/console/recovery'} /></Suspense>
    : <Console />}</I18nProvider>,
);
