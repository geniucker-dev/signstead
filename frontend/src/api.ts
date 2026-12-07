import { useEffect, useLayoutEffect, useRef, useState } from 'react';

const csrfTokens = new Map<string, string>();
const csrfRequests = new Map<string, Promise<string>>();
const csrfWaiters = new Map<string, Set<() => boolean>>();
type RequestOptions = {
  deliverySession?: string;
  expectedStatus?: number;
  isCurrent?: () => boolean;
  method?: 'PATCH' | 'DELETE';
  onHeaders?: (headers: Headers) => void;
  onStatus?: (status: number) => void;
  returnRepresentation?: boolean;
  signal?: AbortSignal;
  refreshCsrf?: boolean;
};

export async function api<T>(path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  const serialized = body === undefined ? undefined : JSON.stringify(body);
  return send<T>(path, serialized, true, options);
}

export function raceAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  return new Promise((resolve, reject) => {
    const abort = () => reject(new DOMException('Aborted', 'AbortError'));
    if (signal.aborted) abort();
    else signal.addEventListener('abort', abort, { once: true });
    promise.then(
      value => {
        signal.removeEventListener('abort', abort);
        resolve(value);
      },
      error => {
        signal.removeEventListener('abort', abort);
        reject(error);
      },
    );
  });
}

async function send<T>(path: string, body: string | undefined, refresh: boolean, options?: RequestOptions): Promise<T> {
  if (options?.isCurrent?.() === false) throw new ApiError(409, 'security_session_changed');
  const isConsole = path.startsWith('/api/console/');
  const isProject = path.startsWith('/api/project/');
  const csrfPath = isConsole ? '/api/console/csrf' : '/api/project/csrf';
  const waiterCheck = () => !options?.signal?.aborted && (options?.isCurrent?.() ?? true);
  if (body !== undefined && (isConsole || isProject)) {
    if (csrfRequests.has(csrfPath) || !csrfTokens.has(csrfPath)) {
      if (options?.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      await raceAbort(init(csrfPath, waiterCheck), options?.signal);
    }
  }
  if (options?.isCurrent?.() === false) throw new ApiError(409, 'security_session_changed');
  if (options?.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  const response = await fetch(path, body === undefined ? { signal: options?.signal } : {
    signal: options?.signal,
    method: options?.method ?? 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfTokens.get(csrfPath) ?? '',
      ...(options?.deliverySession ? { 'X-Signstead-Delivery-Session': options.deliverySession } : {}),
      ...(options?.returnRepresentation ? { Prefer: 'return=representation' } : {}),
    },
    body,
  });
  options?.onStatus?.(response.status);
  options?.onHeaders?.(response.headers);
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    const code = error.error ?? 'server_error';
    if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
    if (body !== undefined && refresh && options?.refreshCsrf !== false && code === 'csrf_expired' && (isConsole || isProject)) {
      if (options?.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      await raceAbort(init(csrfPath, waiterCheck), options?.signal);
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
      if (new URLSearchParams(location.hash.slice(1)).has('token')) {
        history.replaceState(history.state, '', location.pathname + location.search);
      }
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
