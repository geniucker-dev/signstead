import { useI18n } from './i18n/context';
import { LanguageMenu } from './i18n/LanguageMenu';
import { useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode, type Ref } from 'react';
import * as Label from '@radix-ui/react-label';
import './style.css';

/* ==========================================================================
   API, CSRF, Error Handling & Link Token
   ========================================================================== */
const csrfTokens = new Map<string, string>();
const csrfRequests = new Map<string, Promise<string>>();
const csrfWaiters = new Map<string, Set<() => boolean>>();
type RequestOptions = {
  deliverySession?: string;
  expectedStatus?: number;
  isCurrent?: () => boolean;
  method?: 'PATCH' | 'DELETE';
  returnRepresentation?: boolean;
};

export async function api<T>(path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  const serialized = body === undefined ? undefined : JSON.stringify(body);
  return send<T>(path, serialized, true, options);
}

async function send<T>(path: string, body: string | undefined, refresh: boolean, options?: RequestOptions): Promise<T> {
  if (options?.isCurrent?.() === false) throw new ApiError(409, 'security_session_changed');
  const isConsole = path.startsWith('/api/console/');
  const isProject = path.startsWith('/api/project/');
  const csrfPath = isConsole ? '/api/console/csrf' : '/api/project/csrf';
  if (body !== undefined && (isConsole || isProject)) {
    if (csrfRequests.has(csrfPath) || !csrfTokens.has(csrfPath)) {
      await init(csrfPath, options?.isCurrent);
    }
  }
  if (options?.isCurrent?.() === false) throw new ApiError(409, 'security_session_changed');
  const response = await fetch(path, body === undefined ? {} : {
    method: options?.method ?? 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfTokens.get(csrfPath) ?? '',
      ...(options?.deliverySession ? { 'X-Signstead-Delivery-Session': options.deliverySession } : {}),
      ...(options?.returnRepresentation ? { Prefer: 'return=representation' } : {}),
    },
    body,
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    const code = error.error ?? 'server_error';
    if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
    if (body !== undefined && refresh && code === 'csrf_expired' && (isConsole || isProject)) {
      await init(csrfPath, options?.isCurrent);
      if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
      if (
        path === '/api/console/login' ||
        path === '/api/console/admin-invite' ||
        path === '/api/console/recovery/preview' ||
        path === '/api/project/invite' ||
        path === '/api/project/recover'
      ) {
        return send<T>(path, body, false, options);
      }
      throw new ApiError(response.status, 'csrf_refreshed');
    }
    const isProjectAdmin = path.startsWith('/api/project/admin/');
    if ((isConsole || isProjectAdmin) && ['authentication_required', 'recent_login_required', 'access_denied'].includes(code)) {
      window.dispatchEvent(new CustomEvent('signstead-auth', {
        detail: { code, base: isConsole ? '/api/console' : '/api/project' },
      }));
    }
    throw new ApiError(response.status, code);
  }
  if (options?.expectedStatus !== undefined && response.status !== options.expectedStatus) {
    throw new ApiError(response.status, 'unexpected_response');
  }
  return response.status === 204 ? (undefined as T) : response.json();
}

export function init(path: string, isCurrent: () => boolean = () => true) {
  let waiters = csrfWaiters.get(path);
  if (!waiters) {
    waiters = new Set();
    csrfWaiters.set(path, waiters);
  }
  waiters.add(isCurrent);
  const pending = csrfRequests.get(path);
  if (pending) return pending;
  const initialize = async () => {
    const waiters = csrfWaiters.get(path);
    if (waiters && ![...waiters].some(check => check())) throw new ApiError(409, 'security_session_changed');
    const result = await api<{ csrf: string; project?: string }>(path);
    csrfTokens.set(path, result.csrf);
    return result.project ?? '';
  };
  const request = Promise.resolve(navigator.locks
    ? navigator.locks.request('signstead-csrf', initialize)
    : initialize()).finally(() => {
    csrfWaiters.delete(path);
    csrfRequests.delete(path);
  });
  csrfRequests.set(path, request);
  return request;
}

export class ApiError extends Error {
  constructor(public status: number, code: string) {
    super(code);
  }
}

export class ReauthCancelledError extends Error {
  constructor() {
    super('reauth_cancelled');
    this.name = 'ReauthCancelledError';
  }
}

type ReauthState = { open: boolean; generation: number; sessionId?: string };
export type WithReauth = <T>(
  run: (context: { sessionId: string; isCurrent: () => boolean }) => Promise<T>,
  options?: { sessionId?: string; isValid?: () => boolean; beforeReauth?: () => void },
) => Promise<T>;

export function createStepUpReauth(
  currentSession: () => string | undefined,
  isMounted: () => boolean,
  setState: (state: ReauthState) => void,
  notify: () => void,
) {
  let generation = 0;
  let pending: {
    generation: number;
    sessionId: string;
    promise: Promise<boolean>;
    resolve: (confirmed: boolean) => void;
    settled: boolean;
  } | null = null;

  function settle(confirmed: boolean, expectedGeneration?: number) {
    const entry = pending;
    if (!entry || entry.settled || (expectedGeneration !== undefined && entry.generation !== expectedGeneration)) return;
    entry.settled = true;
    pending = null;
    if (isMounted()) setState({ open: false, generation: entry.generation, sessionId: entry.sessionId });
    if (confirmed) notify();
    entry.resolve(confirmed);
  }

  function isActive(expectedGeneration: number) {
    return Boolean(isMounted() && pending && !pending.settled &&
      pending.generation === expectedGeneration && currentSession() === pending.sessionId);
  }

  function requestReauth(expectedSessionId: string) {
    if (!isMounted() || !expectedSessionId || currentSession() !== expectedSessionId) return Promise.resolve(false);
    if (pending?.sessionId === expectedSessionId && !pending.settled) return pending.promise;
    settle(false);
    let resolve!: (confirmed: boolean) => void;
    const promise = new Promise<boolean>(finish => { resolve = finish; });
    pending = { generation: ++generation, sessionId: expectedSessionId, promise, resolve, settled: false };
    setState({ open: true, generation, sessionId: expectedSessionId });
    return promise;
  }

  const withReauth: WithReauth = async (run, options) => {
    const sessionId = options?.sessionId ?? currentSession();
    if (!sessionId) throw new ApiError(401, 'authentication_required');
    const isCurrent = () => isMounted() && currentSession() === sessionId && (options?.isValid?.() ?? true);
    if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
    const context = { sessionId, isCurrent };
    try {
      return await run(context);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 400 || err.message !== 'recent_login_required') throw err;
      if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
      options?.beforeReauth?.();
      if (!(await requestReauth(sessionId))) throw new ReauthCancelledError();
      if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
      return await run(context);
    }
  };

  return {
    requestReauth,
    isActive,
    complete: (expectedGeneration = pending?.generation) => {
      if (expectedGeneration !== undefined) settle(isActive(expectedGeneration), expectedGeneration);
    },
    cancel: (expectedGeneration?: number) => settle(false, expectedGeneration),
    cancelIfSessionChanged: () => {
      if (pending && pending.sessionId !== currentSession()) settle(false);
    },
    withReauth,
  };
}

export function useStepUpReauth(sessionId?: string) {
  const currentSessionRef = useRef(sessionId);
  currentSessionRef.current = sessionId;
  const mountedRef = useRef(true);
  const [state, setState] = useState<ReauthState>({ open: false, generation: 0 });
  const [controller] = useState(() => createStepUpReauth(
    () => currentSessionRef.current,
    () => mountedRef.current,
    setState,
    () => window.dispatchEvent(new Event('signstead-reauthenticated')),
  ));
  useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      controller.cancel();
    };
  }, [controller]);
  useLayoutEffect(() => {
    controller.cancelIfSessionChanged();
  }, [controller, sessionId]);
  return { ...state, ...controller, open: state.open && controller.isActive(state.generation) };
}

export function shouldRefreshAfterWrite(error: unknown): error is ApiError {
  return error instanceof ApiError && [409, 401, 403].includes(error.status) && error.message !== 'csrf_refreshed' && error.message !== 'recent_login_required';
}

function readLinkToken() {
  return new URLSearchParams(location.hash.slice(1)).get('token') ?? '';
}

export function useLinkToken() {
  const [token, setToken] = useState(readLinkToken);
  useEffect(() => {
    const clearHash = () => {
      if (location.hash) history.replaceState(null, '', location.pathname + location.search);
    };
    const update = () => {
      setToken(readLinkToken());
      clearHash();
    };
    clearHash();
    window.addEventListener('hashchange', update);
    return () => window.removeEventListener('hashchange', update);
  }, []);
  return token;
}

/* ==========================================================================
   1. Minimal Crisp Stroke Icons
   ========================================================================== */
export type IconName =
  | 'logo'
  | 'passkey'
  | 'eye'
  | 'eye-off'
  | 'chevron-down'
  | 'chevron-right'
  | 'copy'
  | 'check'
  | 'alert'
  | 'info'
  | 'shield'
  | 'globe'
  | 'folder'
  | 'users'
  | 'layers'
  | 'apps'
  | 'plug'
  | 'audit'
  | 'plus'
  | 'menu'
  | 'x'
  | 'external'
  | 'refresh'
  | 'lock'
  | 'logout'
  | 'user';

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  const common = {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.85,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true as const,
    className,
  };

  switch (name) {
    case 'logo':
      return (
        <svg {...common} strokeWidth={2}>
          <path d="M12 3L4.5 6.5V12.5C4.5 16.9 7.7 20.4 12 21.5C16.3 20.4 19.5 16.9 19.5 12.5V6.5L12 3Z" />
          <path d="M9.5 11.2C9.5 9.8 10.6 8.8 12 8.8C13.4 8.8 14.5 9.7 14.5 11C14.5 12.5 12.8 12.7 12 13.4V14.8" />
          <circle cx="12" cy="17.2" r="0.6" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'passkey':
      return (
        <svg {...common}>
          <circle cx="9.5" cy="9.5" r="4" />
          <path d="M12.5 12.5L20 20" />
          <path d="M17.5 17.5L19.5 15.5" />
          <path d="M15 15L17 13" />
        </svg>
      );
    case 'eye':
      return (
        <svg {...common}>
          <path d="M2.5 12S6 5.5 12 5.5S21.5 12 21.5 12S18 18.5 12 18.5S2.5 12 2.5 12Z" />
          <circle cx="12" cy="12" r="3" />
        </svg>
      );
    case 'eye-off':
      return (
        <svg {...common}>
          <path d="M3 3L21 21" />
          <path d="M10.6 10.6A2.9 2.9 0 0 0 13.4 13.4" />
          <path d="M9.4 5.8A10.7 10.7 0 0 1 12 5.5C18 5.5 21.5 12 21.5 12A17.7 17.7 0 0 1 17.7 16.4" />
          <path d="M6.4 7.5A17.4 17.4 0 0 0 2.5 12S6 18.5 12 18.5C13.3 18.5 14.5 18.2 15.6 17.7" />
        </svg>
      );
    case 'chevron-down':
      return (
        <svg {...common}>
          <path d="M6 9L12 15L18 9" />
        </svg>
      );
    case 'chevron-right':
      return (
        <svg {...common}>
          <path d="M9 6L15 12L9 18" />
        </svg>
      );
    case 'copy':
      return (
        <svg {...common}>
          <rect x="9" y="9" width="11" height="11" rx="2" />
          <path d="M5 15H4A2 2 0 0 1 2 13V4A2 2 0 0 1 4 2H13A2 2 0 0 1 15 4V5" />
        </svg>
      );
    case 'check':
      return (
        <svg {...common}>
          <path d="M5 12.5L9.5 17L19 7.5" />
        </svg>
      );
    case 'alert':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M12 7.5V12.5" />
          <circle cx="12" cy="16.2" r="0.65" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'info':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M12 11V16.5" />
          <circle cx="12" cy="7.8" r="0.65" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'shield':
      return (
        <svg {...common}>
          <path d="M12 3L4.5 6.5V12.5C4.5 16.9 7.7 20.4 12 21.5C16.3 20.4 19.5 16.9 19.5 12.5V6.5L12 3Z" />
          <path d="M9 12.5L11 14.5L15.5 10" />
        </svg>
      );
    case 'globe':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M2.5 12H21.5" />
          <path d="M12 2.5C14.7 5.2 16 8.5 16 12C16 15.5 14.7 18.8 12 21.5C9.3 18.8 8 15.5 8 12C8 8.5 9.3 5.2 12 2.5Z" />
        </svg>
      );
    case 'folder':
      return (
        <svg {...common}>
          <path d="M3 7.5A2 2 0 0 1 5 5.5H9.2L11 7.5H19A2 2 0 0 1 21 9.5V17.5A2 2 0 0 1 19 19.5H5A2 2 0 0 1 3 17.5V7.5Z" />
        </svg>
      );
    case 'users':
      return (
        <svg {...common}>
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 19C3.5 15.8 6 14 9 14C12 14 14.5 15.8 15 19" />
          <path d="M16.5 6.5A3 3 0 0 1 16.5 11.5" />
          <path d="M17.5 14.5C19.5 15 20.8 16.5 21 19" />
        </svg>
      );
    case 'layers':
      return (
        <svg {...common}>
          <path d="M12 3L3 8L12 13L21 8L12 3Z" />
          <path d="M3 12.5L12 17.5L21 12.5" />
          <path d="M3 17L12 22L21 17" />
        </svg>
      );
    case 'apps':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="16" rx="2.5" />
          <path d="M3 9H21" />
          <circle cx="6.5" cy="6.5" r="0.6" fill="currentColor" stroke="none" />
          <circle cx="9.2" cy="6.5" r="0.6" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'plug':
      return (
        <svg {...common}>
          <path d="M9 3V8" />
          <path d="M15 3V8" />
          <path d="M7 8H17V11.5A5 5 0 0 1 12 16.5A5 5 0 0 1 7 11.5V8Z" />
          <path d="M12 16.5V21" />
        </svg>
      );
    case 'audit':
      return (
        <svg {...common}>
          <path d="M4 12H8L10.5 6L13.5 18L16 12H20" />
        </svg>
      );
    case 'plus':
      return (
        <svg {...common}>
          <path d="M12 5V19" />
          <path d="M5 12H19" />
        </svg>
      );
    case 'menu':
      return (
        <svg {...common}>
          <path d="M4 7H20" />
          <path d="M4 12H20" />
          <path d="M4 17H20" />
        </svg>
      );
    case 'x':
      return (
        <svg {...common}>
          <path d="M6 6L18 18" />
          <path d="M18 6L6 18" />
        </svg>
      );
    case 'external':
      return (
        <svg {...common}>
          <path d="M14 4H20V10" />
          <path d="M10 14L20 4" />
          <path d="M18 14V18A2 2 0 0 1 16 20H6A2 2 0 0 1 4 18V8A2 2 0 0 1 6 6H10" />
        </svg>
      );
    case 'refresh':
      return (
        <svg {...common}>
          <path d="M20 12A8 8 0 1 1 17.6 6.3" />
          <path d="M20 4V9H15" />
        </svg>
      );
    case 'lock':
      return (
        <svg {...common}>
          <rect x="4" y="11" width="16" height="10" rx="2" />
          <path d="M8 11V7A4 4 0 0 1 16 7V11" />
        </svg>
      );
    case 'logout':
      return (
        <svg {...common}>
          <path d="M9 21H5A2 2 0 0 1 3 19V5A2 2 0 0 1 5 3H9" />
          <path d="M16 17L21 12L16 7" />
          <path d="M21 12H9" />
        </svg>
      );
    case 'user':
      return (
        <svg {...common}>
          <circle cx="12" cy="8" r="4" />
          <path d="M4.5 20C5.3 16.2 8.2 14 12 14C15.8 14 18.7 16.2 19.5 20" />
        </svg>
      );
  }
}

/* ==========================================================================
   2. Brand, Language Toggle & Topbar
   ========================================================================== */
export function BrandMark({ projectName, href }: { projectName?: string; href?: string }) {
  const inner = (
    <>
      <span className="brand-mark">
        <Icon name="logo" size={18} />
      </span>
      <span>Signstead</span>
    </>
  );
  return (
    <div className="brand-scope">
      {href ? <a className="brand" href={href}>{inner}</a> : <span className="brand">{inner}</span>}
      {projectName && (
        <>
          <span className="brand-divider" aria-hidden="true">/</span>
          <span className="brand-project-name">{projectName}</span>
        </>
      )}
    </div>
  );
}

export function Brand() {
  return <BrandMark />;
}

export function initialsFromDisplayName(displayName?: string | null): string | null {
  const trimmed = displayName?.trim();
  if (!trimmed) return null;
  const parts = trimmed.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (Array.from(parts[0])[0] + Array.from(parts[1])[0]).toUpperCase();
  return Array.from(trimmed).slice(0, 2).join('').toUpperCase();
}

export function AccountAvatar({
  displayName,
  large = false,
}: {
  displayName?: string | null;
  large?: boolean;
}) {
  const initials = initialsFromDisplayName(displayName);
  return (
    <span className={`avatar-dot${large ? ' avatar-lg' : ''}`} aria-hidden="true">
      {initials ?? <Icon name="user" size={large ? 20 : 14} />}
    </span>
  );
}

export function Topbar({
  projectName,
  homeHref,
  email,
  displayName,
  securityHref,
  onToggleMobileMenu,
  mobileMenuOpen,
  rightSlot,
  auth = false,
}: {
  projectName?: string;
  homeHref?: string;
  email?: string;
  displayName?: string | null;
  securityHref?: string;
  onToggleMobileMenu?: () => void;
  mobileMenuOpen?: boolean;
  rightSlot?: ReactNode;
  auth?: boolean;
}) {
  const { t } = useI18n();
  return (
    <header className={auth ? 'topbar topbar-auth' : 'topbar'}>
      <div className="topbar-left">
        {onToggleMobileMenu && (
          <button
            type="button"
            className="btn btn-ghost btn-icon btn-sm mobile-menu-btn"
            aria-label={
              mobileMenuOpen
                ? (t('closeNavigation'))
                : (t('openNavigation'))
            }
            aria-expanded={mobileMenuOpen}
            onClick={onToggleMobileMenu}
          >
            <Icon name={mobileMenuOpen ? 'x' : 'menu'} size={18} />
          </button>
        )}
        <BrandMark projectName={projectName} href={homeHref} />
      </div>
      <div className="topbar-right">
        {email &&
          (securityHref ? (
            <a className="account-pill" href={securityHref} title={email}>
              <AccountAvatar displayName={displayName} />
              <span className="account-pill-email truncate">{email}</span>
            </a>
          ) : (
            <span className="account-pill" title={email}>
              <AccountAvatar displayName={displayName} />
              <span className="account-pill-email truncate">{email}</span>
            </span>
          ))}
        <LanguageMenu />
        {rightSlot}
      </div>
    </header>
  );
}

/* ==========================================================================
   3. Status Badge, Callout & Empty State
   ========================================================================== */
export type BadgeTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export function StatusBadge({
  tone,
  children,
}: {
  tone: BadgeTone;
  children: ReactNode;
}) {
  return (
    <span className={`badge badge-${tone}`}>
      <span className="badge-dot" aria-hidden="true" />
      {children}
    </span>
  );
}

export function Callout({
  tone = 'info',
  title,
  children,
  role,
}: {
  tone?: 'info' | 'success' | 'warning' | 'danger';
  title?: string;
  children: ReactNode;
  role?: 'alert' | 'status';
}) {
  const icon: IconName =
    tone === 'success' ? 'check' : tone === 'warning' || tone === 'danger' ? 'alert' : 'info';
  return (
    <div className={`callout callout-${tone}`} role={role}>
      <Icon name={icon} size={18} />
      <div className="callout-body">
        {title && <strong className="callout-title">{title}</strong>}
        <div>{children}</div>
      </div>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: IconName;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <Icon name={icon} size={22} />
      </div>
      <p className="empty-title">{title}</p>
      {description && <p className="empty-desc">{description}</p>}
      {action}
    </div>
  );
}

/* ==========================================================================
   4. Form Primitives (Field, Form, SelectField, SegmentedControl, PasswordField, CopyValueField)
   ========================================================================== */
export function Field({
  id,
  name,
  label,
  type = 'text',
  autocomplete,
  minLength,
  maxLength,
  initial,
  value,
  onChange,
  required = true,
  placeholder,
  help,
  readOnly,
  full = true,
  mono = false,
  optionalLabel,
}: {
  id?: string;
  name: string;
  label: string;
  type?: string;
  autocomplete?: string;
  minLength?: number;
  maxLength?: number;
  initial?: string;
  value?: string;
  onChange?: (value: string) => void;
  required?: boolean;
  placeholder?: string;
  help?: string;
  readOnly?: boolean;
  full?: boolean;
  mono?: boolean;
  optionalLabel?: string;
}) {
  const fieldId = id ?? name;
  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      <div className="field-label-row">
        <Label.Root className="field-label" htmlFor={fieldId}>{label}</Label.Root>
        {optionalLabel && <span className="field-optional">{optionalLabel}</span>}
      </div>
      <input
        id={fieldId}
        name={name}
        className={`input${mono ? ' mono' : ''}`}
        type={type}
        required={required}
        autoComplete={autocomplete}
        minLength={minLength}
        maxLength={maxLength}
        defaultValue={initial}
        value={value}
        onChange={onChange && (event => onChange(event.target.value))}
        placeholder={placeholder}
        readOnly={readOnly}
        aria-describedby={help ? `${fieldId}-help` : undefined}
      />
      {help && <p id={`${fieldId}-help`} className="field-help">{help}</p>}
    </div>
  );
}

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost-danger' | 'ghost';

export function Form({
  children,
  action,

  submit,
  secondary = false,
  variant,
  size = 'md',
  fullWidth = false,
  disabled = false,
  className,
  submitIcon,
  extraActions,
  formId,
  hideSubmit = false,
  submitLabel,
}: {
  children?: ReactNode;
  action: (fields: Record<string, string>) => Promise<void>;

  submit: string;
  secondary?: boolean;
  variant?: ButtonVariant;
  size?: 'md' | 'sm';
  fullWidth?: boolean;
  disabled?: boolean;
  className?: string;
  submitIcon?: IconName;
  extraActions?: ReactNode;
  formId?: string;
  hideSubmit?: boolean;
  submitLabel?: string;
}) {
  const { formatError, t } = useI18n();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();

  async function sendForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || disabled) return;
    setPending(true);
    setError(undefined);
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const fields = Object.fromEntries(new FormData(event.currentTarget, submitter)) as Record<string, string>;
    try {
      await action(fields);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) setError(err);
    } finally {
      setPending(false);
    }
  }

  const resolvedVariant: ButtonVariant = variant ?? (secondary ? 'secondary' : 'primary');
  const btnClass = [
    'btn',
    `btn-${resolvedVariant}`,
    size === 'sm' ? 'btn-sm' : '',
    fullWidth ? 'btn-full' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <form id={formId} className={className ?? 'form-stack'} onSubmit={sendForm}>
      {children}
      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {formatError(error)}
        </Callout>
      )}
      {!hideSubmit && (
        extraActions ? (
          <div className="btn-group">
            <button type="submit" className={btnClass} aria-label={submitLabel} title={submitLabel} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (t('working')) : submit}
            </button>
            {extraActions}
          </div>
        ) : (
          <div>
            <button type="submit" className={btnClass} aria-label={submitLabel} title={submitLabel} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (t('working')) : submit}
            </button>
          </div>
        )
      )}
    </form>
  );
}

export function SelectField({
  id,
  name,
  label,
  ariaLabel,
  value,
  defaultValue,
  onChange,
  disabled,
  required,
  compact,
  help,
  full = true,
  children,
}: {
  id?: string;
  name?: string;
  label?: string;
  ariaLabel?: string;
  value?: string;
  defaultValue?: string;
  onChange?: (value: string) => void;
  disabled?: boolean;
  required?: boolean;
  compact?: boolean;
  help?: string;
  full?: boolean;
  children: ReactNode;
}) {
  const fallbackId = useId();
  const fieldId = id ?? fallbackId;
  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      {label && (
        <Label.Root className="field-label" htmlFor={fieldId}>
          {label}
        </Label.Root>
      )}
      <div className="select-wrap">
        <select
          id={fieldId}
          name={name}
          aria-label={!label ? ariaLabel : undefined}
          className={`select-control${compact ? ' select-control-sm' : ''}`}
          value={value}
          defaultValue={defaultValue}
          disabled={disabled}
          required={required}
          onChange={e => onChange?.(e.target.value)}
        >
          {children}
        </select>
        <Icon name="chevron-down" size={16} className="select-chevron" />
      </div>
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}

export function SegmentedControl<T extends string>({
  name,
  label,
  value,
  options,
  onChange,
}: {
  name?: string;
  label: string;
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="field field-full">
      <span className="field-label">{label}</span>
      {name && <input type="hidden" name={name} value={value} />}
      <div className="segmented" role="radiogroup" aria-label={label}>
        {options.map(option => (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={value === option.value}
            className="segmented-item"
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export function PasswordField({
  inputRef,
  id,
  name,
  label,
  value,
  onChange,
  autoComplete,
  minLength,
  maxLength = 1024,
  required = true,
  placeholder,
  error,
  showMinLengthHint,

  full = true,
}: {
  inputRef?: Ref<HTMLInputElement>;
  id?: string;
  name: string;
  label: string;
  value?: string;
  onChange?: (val: string) => void;
  autoComplete: 'current-password' | 'new-password';
  minLength?: number;
  maxLength?: number;
  required?: boolean;
  placeholder?: string;
  error?: string;
  showMinLengthHint?: boolean;

  full?: boolean;
}) {
  const { t } = useI18n();
  const [visible, setVisible] = useState(false);
  const [uncontrolledLen, setUncontrolledLen] = useState(0);
  const autoId = useId();
  const inputId = id ?? name ?? autoId;
  const errId = `${inputId}-error`;
  const effectiveLen = typeof value === 'string' ? value.length : uncontrolledLen;
  const metMin = Boolean(minLength && effectiveLen >= minLength);

  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      <Label.Root className="field-label" htmlFor={inputId}>
        {label}
      </Label.Root>
      <div className="input-action-wrap">
        <input
          ref={inputRef}
          id={inputId}
          name={name}
          className="input"
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={e => {
            if (onChange) onChange(e.target.value);
            else setUncontrolledLen(e.target.value.length);
          }}
          autoComplete={autoComplete}
          minLength={minLength}
          maxLength={maxLength}
          required={required}
          placeholder={placeholder}
          aria-invalid={Boolean(error) || undefined}
          aria-describedby={error ? errId : undefined}
        />
        <button
          type="button"
          className="input-inline-btn"
          aria-label={visible ? (t('hidePassword')) : (t('showPassword'))}
          onClick={() => setVisible(v => !v)}
        >
          <Icon name={visible ? 'eye-off' : 'eye'} size={17} />
        </button>
      </div>
      {showMinLengthHint && minLength && (
        <div className="pw-rules">
          <span className={`pw-rule${metMin ? ' is-met' : ''}`}>
            {metMin ? (
              <Icon name="check" size={14} />
            ) : (
              <span
                aria-hidden="true"
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  background: 'currentColor',
                  opacity: 0.45,
                  display: 'inline-block',
                  marginInline: 4,
                }}
              />
            )}
            {t('atLeastMinLengthCharacters', { minLength })}
          </span>
        </div>
      )}
      {error && (
        <p id={errId} className="field-error" role="alert">
          <Icon name="alert" size={14} />
          {error}
        </p>
      )}
    </div>
  );
}

export function CopyValueField({
  label,
  value,

  help,
}: {
  label: string;
  value: string;

  help?: string;
}) {
  const { t } = useI18n();
  const [status, setStatus] = useState<'idle' | 'copied' | 'manual'>('idle');
  const id = useId();
  return (
    <div className="field field-full copy-field">
      <Label.Root className="field-label" htmlFor={id}>
        {label}
      </Label.Root>
      <div className="copy-row">
        <input
          id={id}
          className="input mono"
          readOnly
          value={value}
          aria-label={label}
          onFocus={e => e.target.select()}
        />
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(value);
              setStatus('copied');
            } catch {
              setStatus('manual');
            }
          }}
        >
          <Icon name={status === 'copied' ? 'check' : 'copy'} size={15} />
          {status === 'copied' ? (t('copied')) : (t('copy'))}
        </button>
      </div>
      {status !== 'idle' && (
        <p className="field-help" role="status">
          {status === 'copied'
            ? (t('copiedToClipboard'))
            : (t('copyTheValueManually'))}
        </p>
      )}
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}

export const CopyCredential = CopyValueField;

/* ==========================================================================
   5. Unified Single Login Domain Input
   ========================================================================== */
export function SingleLoginDomainField({
  id = 'project-login-host',
  name = 'host',
  value,
  onChange,
  preconfiguredHosts,

  optional = true,
  readOnly = false,
  help,
}: {
  id?: string;
  name?: string;
  value: string;
  onChange: (host: string) => void;
  preconfiguredHosts: string[];

  optional?: boolean;
  readOnly?: boolean;
  help?: string;
}) {
  const { t } = useI18n();

  return (
    <div className="field field-full">
      <div className="field-label-row">
        <Label.Root className="field-label" htmlFor={id}>
          {t('loginDomain')}
        </Label.Root>
        {optional && <span className="field-optional">{t('optionalForDraft')}</span>}
      </div>
      <input
        id={id}
        name={name}
        className="input mono"
        placeholder="id.example.org"
        autoComplete="off"
        spellCheck={false}
        readOnly={readOnly}
        value={value}
        onChange={e => onChange(e.target.value)}
      />
      {!readOnly && preconfiguredHosts.length > 0 && (
        <div className="chip-row" aria-label={t('preConfiguredHosts')}>
          <span className="field-help">{t('preConfiguredSuggestions')}</span>
          {preconfiguredHosts.map(host => (
            <button
              key={host}
              type="button"
              className={`chip-btn${value.trim().toLowerCase() === host.toLowerCase() ? ' is-active' : ''}`}
              onClick={() => onChange(host)}
            >
              <Icon name="globe" size={13} />
              {host}
            </button>
          ))}
        </div>
      )}
      <p className="field-help">
        {help ??
          t('ensureDNSAndYourHTTPSIngressEGCaddyRoute')}
      </p>
    </div>
  );
}

/* ==========================================================================
   6. Member Identity Header & Optional Profile Editor (Unset / Partial / Set)
   ========================================================================== */
export function MemberIdentityHeader({
  email,
  displayName,
  username,

  securityHref,
  onSignOut,
  signingOut = false,
}: {
  email: string;
  displayName?: string | null;
  username?: string | null;

  securityHref: string;
  onSignOut: () => void;
  signingOut?: boolean;
}) {
  const { t } = useI18n();

  const cleanName = displayName?.trim() || null;
  const cleanUser = username?.trim() || null;
  const domainStart = Math.max(0, email.lastIndexOf('@'));

  return (
    <section className="card portal-identity">
      <div
        className="card-body"
        style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.875rem', minWidth: 0 }}>
          <AccountAvatar displayName={cleanName} large />
          <div style={{ minWidth: 0 }}>
            <h1 style={{ overflowWrap: 'anywhere' }}>
              {cleanName ?? <>{email.slice(0, domainStart)}<wbr />{email.slice(domainStart)}</>}
            </h1>
            <div className="item-row-meta" style={{ marginTop: '0.2rem' }}>
              {cleanName ? <span>{email}</span> : <span>{t('displayNameNotSet')}</span>}
              <span>·</span>
              {cleanUser ? <code>@{cleanUser}</code> : <span>{t('usernameNotSet')}</span>}
            </div>
          </div>
        </div>
        <div className="btn-group">
          <a className="btn btn-secondary" href={securityHref}>
            <Icon name="shield" size={16} />
            {t('accountSecurity')}
          </a>
          <button type="button" className="btn btn-ghost" disabled={signingOut} onClick={onSignOut}>
            <Icon name="logout" size={16} />
            {signingOut ? t('working') : t('signOut2')}
          </button>
        </div>
      </div>
    </section>
  );
}

export function MemberProfileFields({
  displayName,
  username,

  onDisplayNameChange,
  onUsernameChange,
}: {
  displayName: string;
  username: string;

  onDisplayNameChange: (val: string) => void;
  onUsernameChange: (val: string) => void;
}) {
  const { t } = useI18n();

  const dnUnset = !displayName.trim();
  const unUnset = !username.trim();
  return (
    <div className="form-grid-2">
      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-display-name">
            {t('displayName')}
          </Label.Root>
          <span className="field-optional">
            {dnUnset ? t('optionalNotSet') : t('optional2')}
          </span>
        </div>
        <input
          id="profile-display-name"
          name="display_name"
          className="input"
          maxLength={100}
          value={displayName}
          placeholder={t('leaveBlankIfNotNeeded')}
          onChange={e => onDisplayNameChange(e.target.value)}
        />
        <p className="field-help">
          {t('upTo100CharactersClearAndSaveToUnset')}
        </p>
      </div>

      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-username">
            {t('username')}
          </Label.Root>
          <span className="field-optional">
            {unUnset ? t('optionalNotSet') : t('optional2')}
          </span>
        </div>
        <input
          id="profile-username"
          name="username"
          className="input mono"
          maxLength={48}
          value={username}
          placeholder={t('leaveBlankIfNotNeeded')}
          onChange={e => onUsernameChange(e.target.value)}
        />
        <p className="field-help">
          {t('whenSet348LettersNumbersPeriodsUnderscoresOrHyphens')}
        </p>
      </div>
    </div>
  );
}
