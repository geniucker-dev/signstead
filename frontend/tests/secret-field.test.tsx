import { expect, spyOn, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import * as i18n from '../src/i18n/context';
import messages from '../src/i18n/messages/en';
import { SecretField } from '../src/secret_rotation';
import { applySecretChangeToDetails, createSecretFieldState, secretMask, type SecretFieldState } from '../src/secret_field_state';
import type { Application } from '../src/applications';
import type { Details } from '../src/project_admin';

const reveal = async () => 'fixture-secret';
const write = async () => {};
const cancelled = () => false;

class Display extends EventTarget {
  hidden = false;
  setHidden(hidden: boolean) {
    this.hidden = hidden;
    this.dispatchEvent(new Event('visibilitychange'));
  }
}

test('renders the initial mask and the legacy note without reveal actions', () => {
  const translator = spyOn(i18n, 'useI18n').mockReturnValue({
    t: key => messages[key],
    formatError: String,
  } as unknown as ReturnType<typeof i18n.useI18n>);
  try {
    const object = { id: 'id', name: 'Website', secret_revision: 'revision', previous_secret_expires_at: null };
    const render = (secret_retrievable: boolean) => renderToStaticMarkup(
      <SecretField label="Client secret" object={{ ...object, secret_retrievable }}
        kind="website" active sessionKey="session" reveal={reveal} />,
    );
    const initial = render(true);
    expect(initial).toContain(`value="${secretMask}"`);
    expect(initial).toContain('>Copy secret</button>');
    expect(initial).toContain('>Show</button>');
    const legacy = render(false);
    expect(legacy).toContain(messages.secretLegacyUnavailable);
    expect(legacy).not.toContain('<button');
    expect(legacy).not.toContain('<input');
  } finally {
    translator.mockRestore();
  }
});

test('reveals for 30 seconds and then masks again', async () => {
  let state: SecretFieldState = {};
  let expire: () => void = () => {};
  const schedule = ((callback: () => void, delay: number) => {
    expect(delay).toBe(30_000);
    expire = callback;
    return setTimeout(callback, delay);
  }) as typeof setTimeout;
  const field = createSecretFieldState(next => { state = next; }, schedule);
  const cleanup = field.bindVisibility(new Display());
  try {
    expect(state.revealed ?? secretMask).toBe(secretMask);
    await field.request(false, reveal, write, cancelled);
    expect(state.revealed).toBe('fixture-secret');
    expire();
    expect(state.revealed ?? secretMask).toBe(secretMask);
  } finally {
    cleanup();
  }
});

test('a successful replacement masks the old value and copies the new revision while refresh waits', async () => {
  const application: Application = {
    id: 'id', name: 'Website', client_type: 'confidential_web', enabled: true,
    revision: 'config', secret_revision: 'old', secret_retrievable: true,
    previous_secret_expires_at: '2026-12-04T00:00:00Z', oidc_enabled: true,
    launch_url: null, redirect_uris: [], token_auth_method: 'client_secret_basic',
    allow_no_pkce: false, consent_mode: 'implicit', resource_grants: [], connections: [],
  };
  const details: Pick<Details, 'applications' | 'clients' | 'resources'> = {
    applications: [application], clients: [application], resources: [],
  };
  let state: SecretFieldState = {};
  const field = createSecretFieldState(next => { state = next; });
  const display = new Display();
  let cleanup = field.bindVisibility(display);
  const refresh = Promise.withResolvers<void>();
  try {
    await field.request(false, reveal, write, cancelled);
    expect(state.revealed).toBe('fixture-secret');

    const result = await Promise.resolve({
      id: application.id, secret_revision: 'new', secret_retrievable: true as const,
      previous_secret_expires_at: application.previous_secret_expires_at,
    });
    const next = applySecretChangeToDetails(details, {
      id: application.id, kind: 'website', revision: 'old', operation: 'replace_new',
    }, result);
    // Model the layout effect's cleanup and rebind when the revision prop changes.
    if (next.applications[0].secret_revision !== details.applications[0].secret_revision) {
      cleanup();
      cleanup = field.bindVisibility(display);
    }
    const pendingRefresh = refresh.promise.then(() => { cleanup(); });
    expect(state.revealed ?? secretMask).toBe(secretMask);
    const copied: string[] = [];
    await field.request(true, async () => {
      expect(next.applications[0].secret_revision).toBe('new');
      return 'replacement-secret';
    }, async value => { copied.push(value); }, cancelled);
    expect(copied).toEqual(['replacement-secret']);
    refresh.resolve();
    await pendingRefresh;
  } finally {
    refresh.resolve();
    cleanup();
  }
});

test('copies a masked value without exposing it, with a manual fallback on clipboard failure', async () => {
  let state: SecretFieldState = {};
  const field = createSecretFieldState(next => { state = next; });
  const cleanup = field.bindVisibility(new Display());
  try {
    const values: string[] = [];
    await field.request(true, reveal, async value => { values.push(value); }, cancelled);
    expect(values).toEqual(['fixture-secret']);
    expect(state).toEqual({ revealed: undefined, copyStatus: 'copied' });

    await field.request(true, reveal, async () => { throw new Error('Clipboard denied'); }, cancelled);
    expect(state).toEqual({ revealed: 'fixture-secret', copyStatus: 'manual' });

    await field.request(true, async () => { throw new Error('Unexpected reveal'); },
      async value => { values.push(value); }, cancelled);
    expect(values).toEqual(['fixture-secret', 'fixture-secret']);
    expect(state).toEqual({ revealed: 'fixture-secret', copyStatus: 'copied' });
  } finally {
    cleanup();
  }
});

test('hiding clears displayed plaintext and cancels requests awaiting reveal', async () => {
  let state: SecretFieldState = {};
  const display = new Display();
  const field = createSecretFieldState(next => { state = next; });
  const cleanup = field.bindVisibility(display);
  try {
    await field.request(false, reveal, write, cancelled);
    display.dispatchEvent(new Event('blur'));
    expect(state.revealed).toBe('fixture-secret');
    display.setHidden(true);
    expect(state).toEqual({});

    display.setHidden(false);
    const pending = Promise.withResolvers<string>();
    const values: string[] = [];
    const copy = field.request(true, () => pending.promise, async value => { values.push(value); }, cancelled);
    display.setHidden(true);
    pending.resolve('late-secret');
    await copy;
    expect(values).toEqual([]);
    expect(state).toEqual({});
  } finally {
    cleanup();
  }
});

for (const reason of ['unmount', 'revision change', 'session change']) {
  test(`${reason} invalidates a pending reveal`, async () => {
    let state: SecretFieldState = {};
    let publications = 0;
    const display = new Display();
    const field = createSecretFieldState(next => { state = next; publications++; });
    const cleanup = field.bindVisibility(display);
    const pending = Promise.withResolvers<string>();
    const request = field.request(false, () => pending.promise, write, cancelled);
    cleanup();
    const rebind = reason === 'unmount' ? undefined : field.bindVisibility(display);
    try {
      const before = publications;
      pending.resolve('late-secret');
      await request;
      expect(publications).toBe(before);
      expect(state.revealed).toBeUndefined();
    } finally {
      rebind?.();
    }
  });
}

test('cancelling step-up leaves the field masked and ready to retry', async () => {
  let state: SecretFieldState = {};
  const field = createSecretFieldState(next => { state = next; });
  const error = new Error('Confirmation cancelled');
  await field.request(false, async () => { throw error; }, write, value => value === error);
  expect(state.revealed).toBeUndefined();
  expect(state.error).toBeUndefined();
  expect(state.pending).toBeFalsy();
});
