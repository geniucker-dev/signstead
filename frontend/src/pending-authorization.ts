import { useEffect, useRef, useState } from 'react';
import { api, ApiError } from './shared';

export type PendingAuthorizationPreload<T> = () => Promise<T> | undefined;

function isForeground() {
  return !document.hidden && document.hasFocus();
}

export function preloadPendingAuthorization<T>(path?: string): PendingAuthorizationPreload<T> | undefined {
  if (!path || !isForeground()) return undefined;
  let pending: Promise<T> | undefined;
  const invalidate = () => {
    pending = undefined;
    window.removeEventListener('blur', invalidate);
    document.removeEventListener('visibilitychange', visibility);
  };
  const visibility = () => {
    if (!isForeground()) invalidate();
  };
  window.addEventListener('blur', invalidate);
  document.addEventListener('visibilitychange', visibility);
  pending = api<T>(path);
  void pending.catch(() => {});
  return () => {
    const request = isForeground() ? pending : undefined;
    invalidate();
    return request;
  };
}

export function usePendingAuthorization<T>(path?: string, preload?: PendingAuthorizationPreload<T>) {
  const [request, setRequest] = useState<T>();
  const [error, setError] = useState<unknown>();
  const [checking, setChecking] = useState(Boolean(path));
  const checkedRequest = useRef<T>(undefined);
  const controls = useRef<{ refresh: () => void; fail: (error: unknown) => void }>(undefined);

  useEffect(() => {
    if (!path) return;
    let generation = 0;
    let checked = false;
    let expired = false;
    let away = !isForeground();
    const invalidate = () => {
      generation++;
      checked = false;
      checkedRequest.current = undefined;
      if (!expired) setChecking(true);
    };
    const read = async (initial?: Promise<T>) => {
      if (checked || expired) return;
      checked = true;
      const current = ++generation;
      setChecking(true);
      setError(undefined);
      try {
        const request = await (initial ?? api<T>(path));
        if (current !== generation) return;
        checkedRequest.current = request;
        setRequest(request);
      } catch (error) {
        if (current === generation) {
          expired = error instanceof ApiError && error.message === 'invalid_authorization';
          setError(error);
        }
      } finally {
        if (current === generation) setChecking(false);
      }
    };
    const foreground = () => {
      if (document.hidden) return;
      away = false;
      void read();
    };
    const background = () => {
      away = true;
      invalidate();
    };
    const visibility = () => {
      if (!isForeground()) background();
      else foreground();
    };
    controls.current = {
      refresh: () => { invalidate(); if (!away) foreground(); },
      fail: error => {
        expired = true;
        invalidate();
        setChecking(false);
        setError(error);
      },
    };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('blur', background);
    window.addEventListener('focus', foreground);
    const initial = preload?.();
    if (!away) void read(initial);
    return () => {
      generation++;
      controls.current = undefined;
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('blur', background);
      window.removeEventListener('focus', foreground);
    };
  }, [path, preload]);

  return {
    request, error, checking,
    failed: error instanceof ApiError && error.message === 'invalid_authorization',
    blocked: Boolean(path) && (checking || Boolean(error) || !request),
    canSubmit: () => !path || (request !== undefined && checkedRequest.current === request),
    refresh: () => controls.current?.refresh(),
    fail: (error: unknown) => controls.current?.fail(error),
  };
}
