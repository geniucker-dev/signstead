import type { Details } from './project_admin';
import type { SecretChange, SecretState } from './secret_rotation';

export const secretMask = '••••••••••••••••';

export type SecretChangeResult = Pick<SecretState, 'id' | 'previous_secret_expires_at'> & {
  secret_revision: string;
  secret_retrievable: true;
};

export function applySecretChangeToDetails(
  details: Pick<Details, 'applications' | 'clients' | 'resources'>,
  change: SecretChange,
  result: SecretChangeResult | undefined,
) {
  const matches = (object: Pick<SecretState, 'id' | 'secret_revision'>) =>
    object.id === change.id && object.secret_revision === change.revision;
  const patch = result ?? { previous_secret_expires_at: null };
  if (change.kind === 'mcp-resource') {
    return {
      ...details,
      resources: details.resources.map(resource =>
        resource.access_token_format === 'opaque' && matches(resource) ? { ...resource, ...patch } : resource),
    };
  }

  function updateApplications(applications: Details['applications']) {
    return applications.map(application =>
      application.client_type === 'confidential_web' && matches(application) ? { ...application, ...patch } : application);
  }
  return {
    applications: updateApplications(details.applications),
    clients: updateApplications(details.clients),
    resources: details.resources.map(resource => ({
      ...resource,
      clients: resource.clients.map(client => matches(client) ? { ...client, ...patch } : client),
    })),
  };
}

export type SecretFieldState = {
  revealed?: string;
  copyStatus?: 'copied' | 'manual';
  error?: unknown;
  pending?: boolean;
};

export function createSecretFieldState(publish: (state: SecretFieldState) => void, schedule = setTimeout) {
  let state: SecretFieldState = {};
  let generation = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const update = (next: SecretFieldState) => { state = next; publish(next); };
  function clear(notify = true) {
    generation++;
    clearTimeout(timer);
    state = {};
    if (notify) publish(state);
  }
  function show(secret: string, copyStatus?: 'manual') {
    clearTimeout(timer);
    timer = schedule(() => clear(), 30_000);
    update({ revealed: secret, copyStatus });
  }
  async function request(
    copy: boolean,
    reveal: (isCurrent: () => boolean) => Promise<string>,
    write: (value: string) => Promise<void>,
    isCancelled: (error: unknown) => boolean,
  ) {
    if (state.pending) return;
    if (!copy && state.revealed) { clear(); return; }
    const requestGen = ++generation;
    const isCurrent = () => requestGen === generation;
    const revealed = state.revealed;
    update({ revealed, pending: true });
    try {
      const secret = revealed ?? await reveal(isCurrent);
      if (!isCurrent()) return;
      if (!copy) { show(secret); return; }

      try {
        await write(secret);
        if (isCurrent()) update({ revealed, copyStatus: 'copied' });
      } catch {
        if (isCurrent()) show(secret, 'manual');
      }
    } catch (error) {
      if (isCurrent()) update({ revealed, error: isCancelled(error) ? undefined : error });
    }
  }
  function bindVisibility(document: Pick<Document, 'hidden' | 'addEventListener' | 'removeEventListener'>) {
    clear();
    const onVisibilityChange = () => { if (document.hidden) clear(); };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
      clear(false);
    };
  }
  return { bindVisibility, request };
}
