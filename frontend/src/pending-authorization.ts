import { useEffect, useRef, useState } from 'react';
import { api, ApiError, init } from './shared';

export function usePendingAuthorization<T>(path?: string) {
  const [request, setRequest] = useState<T>();
  const [project, setProject] = useState('');
  const [error, setError] = useState<unknown>();
  const [checking, setChecking] = useState(Boolean(path));
  const checkedRequest = useRef<T>(undefined);
  const controls = useRef<{ refresh: () => void; fail: (error: unknown) => void }>(undefined);

  useEffect(() => {
    if (!path) return;
    let generation = 0;
    let checked = false;
    let expired = false;
    let away = document.hidden || !document.hasFocus();
    let initialized: Promise<string> | undefined;
    const invalidate = () => {
      generation++;
      checked = false;
      checkedRequest.current = undefined;
      if (!expired) setChecking(true);
    };
    const read = async () => {
      if (checked || expired) return;
      checked = true;
      const current = ++generation;
      setChecking(true);
      setError(undefined);
      try {
        initialized ??= init('/api/project/csrf').catch(error => {
          initialized = undefined;
          throw error;
        });
        const project = await initialized;
        if (current !== generation) return;
        const request = await api<T>(path);
        if (current !== generation) return;
        checkedRequest.current = request;
        setProject(project);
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
      if (document.hidden || !document.hasFocus()) background();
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
    if (!away) foreground();
    return () => {
      generation++;
      controls.current = undefined;
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('blur', background);
      window.removeEventListener('focus', foreground);
    };
  }, [path]);

  return {
    request, project, error, checking,
    failed: error instanceof ApiError && error.message === 'invalid_authorization',
    blocked: Boolean(path) && (checking || Boolean(error) || !request),
    canSubmit: () => !path || (request !== undefined && checkedRequest.current === request),
    refresh: () => controls.current?.refresh(),
    fail: (error: unknown) => controls.current?.fail(error),
  };
}
