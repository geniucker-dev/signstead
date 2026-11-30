import { useEffect } from 'react';
import { api } from './shared';

export function usePendingAuthorization<T>(path: string, pending: boolean,
  update: (value: T) => void, showError: (error: unknown) => void) {
  useEffect(() => {
    if (!pending) return;
    let generation = 0;
    let checking = false;
    const invalidate = () => {
      generation++;
      checking = false;
    };
    const refresh = () => {
      if (document.hidden || checking) return;
      checking = true;
      const current = ++generation;
      void api<T>(path).then(value => {
        if (current !== generation) return;
        showError(undefined);
        update(value);
      }).catch(error => {
        if (current === generation) showError(error);
      }).finally(() => {
        if (current === generation) checking = false;
      });
    };
    const visibility = () => {
      if (document.hidden) invalidate();
      else refresh();
    };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('focus', refresh);
    return () => {
      invalidate();
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('focus', refresh);
    };
  }, [path, pending, update, showError]);
}
