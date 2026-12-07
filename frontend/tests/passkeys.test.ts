import { afterEach, beforeEach, expect, mock, test } from 'bun:test';
import {
  assertKey, clearPasskeyPreferred, createConditionalPasskeyLogin, isPasskeyPreferred, markPasskeyPreferred,
  PasskeyAbortedError, startConditionalPasskeyLogin,
} from '../src/passkeys';
import { init } from '../src/shared';

const base = '/test-passkeys';
const credential = { id: 'credential' };
class TestPublicKeyCredential {
  static parseRequestOptionsFromJSON(value: unknown) { return value; }
  static parseCreationOptionsFromJSON(value: unknown) { return value; }
  static async isConditionalMediationAvailable() { return true; }
  toJSON() { return credential; }
}

const descriptors = new Map<string, PropertyDescriptor | undefined>();
function install(name: string, value: unknown) {
  if (!descriptors.has(name)) descriptors.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}

const get = mock(async (_options: CredentialRequestOptions): Promise<unknown> => new TestPublicKeyCredential());
const fetchApi = mock(async (_path: string, _options: RequestInit): Promise<Response> => Response.json({}));
const focus = Object.assign(new EventTarget(), { isSecureContext: true });
const visibility = Object.assign(new EventTarget(), { hidden: false });
const storage = new Map<string, string>();
const live: ReturnType<typeof startConditionalPasskeyLogin>[] = [];
const request = { id: 'challenge', publicKey: { challenge: 'test' } };
const waitFor = async (condition: () => boolean) => {
  for (let i = 0; i < 100 && !condition(); i++) await Bun.sleep(5);
  expect(condition()).toBe(true);
};

beforeEach(() => {
  storage.clear();
  get.mockReset();
  get.mockImplementation(async () => new TestPublicKeyCredential());
  fetchApi.mockReset();
  fetchApi.mockImplementation(async path => Response.json(path.endsWith('/start') ? request : { review: 'review' }));
  visibility.hidden = false;
  install('window', focus);
  install('document', visibility);
  install('navigator', { credentials: { get } });
  install('PublicKeyCredential', TestPublicKeyCredential);
  install('fetch', fetchApi);
  install('localStorage', {
    getItem: (key: string) => storage.get(key),
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
});
afterEach(async () => {
  await Promise.all(live.splice(0).map(login => login.abort()));
  for (const [name, descriptor] of descriptors) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else Reflect.deleteProperty(globalThis, name);
  }
  descriptors.clear();
});

function start(ttlMs?: number) {
  const done = mock();
  const onError = mock();
  const login = startConditionalPasskeyLogin(base, 'transaction', () => ({ done, onError, ttlMs }));
  live.push(login);
  return { ...login, done, onError };
}

test('stores a browser-local flag and tolerates unavailable storage', () => {
  expect(isPasskeyPreferred()).toBe(false);
  markPasskeyPreferred();
  expect([...storage]).toEqual([['signstead.passkey_preferred', '1']]);
  expect(isPasskeyPreferred()).toBe(true);
  clearPasskeyPreferred();
  expect(isPasskeyPreferred()).toBe(false);
  const fail = () => { throw new Error('Storage disabled'); };
  install('localStorage', { getItem: fail, setItem: fail, removeItem: fail });
  expect(isPasskeyPreferred()).toBe(false);
  expect(markPasskeyPreferred).not.toThrow();
  expect(clearPasskeyPreferred).not.toThrow();
  install('localStorage', undefined);
  expect(isPasskeyPreferred()).toBe(false);
  expect(markPasskeyPreferred).not.toThrow();
  expect(clearPasskeyPreferred).not.toThrow();
});

test('assertion forwards mediation and one signal, and remembers success after finish', async () => {
  const { signal } = new AbortController();
  const onCredentialObtained = mock(() => {
    expect(fetchApi).toHaveBeenCalledTimes(1);
    expect(isPasskeyPreferred()).toBe(false);
  });
  await expect(assertKey(base, { signal, mediation: 'conditional', onCredentialObtained }))
    .resolves.toEqual({ review: 'review' });
  expect(get).toHaveBeenCalledWith({ publicKey: request.publicKey, signal, mediation: 'conditional' });
  expect(fetchApi.mock.calls.map(([, options]) => options.signal)).toEqual([signal, signal]);
  expect(onCredentialObtained).toHaveBeenCalledTimes(1);
  expect(isPasskeyPreferred()).toBe(true);
});

test('explicit assertion finishes after a visible blur blocks new starts', async () => {
  let canSubmit = true;
  get.mockImplementation(async () => {
    canSubmit = false;
    focus.dispatchEvent(new Event('blur'));
    return new TestPublicKeyCredential();
  });
  await expect(assertKey(base, {
    canSubmit: () => canSubmit,
    canFinish: () => !visibility.hidden,
  })).resolves.toEqual({ review: 'review' });
  await expect(assertKey(base, { canSubmit: () => canSubmit }))
    .rejects.toThrow('security_session_changed');
  expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([
    base + '/passkeys/assert/start', base + '/passkeys/assert/finish',
  ]);
});

test('conditional assertion waits for focus and completes during a visible blur', async () => {
  let canSubmit = false;
  const result = Promise.withResolvers<TestPublicKeyCredential>();
  get.mockReturnValue(result.promise);
  const done = mock();
  const login = startConditionalPasskeyLogin(base, 'transaction', () => ({
    canSubmit: () => canSubmit,
    canFinish: () => !visibility.hidden,
    done,
  }));
  live.push(login);
  await Promise.resolve();
  expect(fetchApi).not.toHaveBeenCalled();

  canSubmit = true;
  focus.dispatchEvent(new Event('focus'));
  await waitFor(() => get.mock.calls.length === 1);
  canSubmit = false;
  focus.dispatchEvent(new Event('blur'));
  result.resolve(new TestPublicKeyCredential());
  await waitFor(() => done.mock.calls.length === 1);
  expect(done).toHaveBeenCalledWith({ review: 'review' });
  expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([
    base + '/passkeys/assert/start', base + '/passkeys/assert/finish',
  ]);
});

test('aborting during assertion start prevents prompting or saving preference', async () => {
  const controller = new AbortController();
  fetchApi.mockImplementation(async () => {
    controller.abort();
    throw new DOMException('Aborted', 'AbortError');
  });
  await expect(assertKey(base, { signal: controller.signal })).rejects.toBeInstanceOf(PasskeyAbortedError);
  await expect(assertKey(base, { signal: controller.signal })).rejects.toBeInstanceOf(PasskeyAbortedError);
  expect(fetchApi).toHaveBeenCalledTimes(1);
  expect(get).not.toHaveBeenCalled();
  expect(isPasskeyPreferred()).toBe(false);
});

test('conditional assertion rearms after blur interrupts its wait for CSRF initialization', async () => {
  const projectBase = '/api/project';
  const csrfPath = projectBase + '/csrf';
  const startPath = projectBase + '/passkeys/assert/start';
  const finishPath = projectBase + '/passkeys/assert/finish';
  const csrf = Promise.withResolvers<Response>();
  fetchApi.mockImplementation(async path => {
    if (path === csrfPath) return csrf.promise;
    return Response.json(path === startPath ? request : { review: 'review' });
  });
  let canSubmit = true;
  const initializing = init(csrfPath);
  const checkedDuringBlur = mock();
  const done = mock();
  const login = startConditionalPasskeyLogin(projectBase, 'transaction', () => ({
    canSubmit: () => {
      if (!canSubmit) checkedDuringBlur();
      return canSubmit;
    },
    done,
  }));
  live.push(login);
  await Bun.sleep(0);
  expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([csrfPath]);

  canSubmit = false;
  focus.dispatchEvent(new Event('blur'));
  csrf.resolve(Response.json({ csrf: 'shared-token' }));
  await initializing;
  await waitFor(() => checkedDuringBlur.mock.calls.length > 0);
  expect(get).not.toHaveBeenCalled();

  canSubmit = true;
  focus.dispatchEvent(new Event('focus'));
  await waitFor(() => done.mock.calls.length === 1);
  expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([csrfPath, startPath, finishPath]);
});

test.each([
  { outcome: 'rearms with the new guard', authorized: true },
  { outcome: 'waits when the new guard blocks', authorized: false },
])('conditional assertion $outcome when CSRF settles after the refocus recheck', async ({ authorized }) => {
  const projectBase = '/api/project';
  const csrfPath = projectBase + '/csrf';
  const startPath = projectBase + '/passkeys/assert/start';
  const finishPath = projectBase + '/passkeys/assert/finish';
  const csrf = Promise.withResolvers<Response>();
  const rejectedGuard1 = mock();
  fetchApi.mockImplementation(async path => {
    if (path === csrfPath) return csrf.promise;
    if (path === startPath) expect(rejectedGuard1).toHaveBeenCalledTimes(1);
    return Response.json(path === startPath ? request : { review: 'review' });
  });
  let activeGeneration = 1;
  const guard1 = mock(() => {
    const allowed = activeGeneration === 1;
    if (!allowed) rejectedGuard1();
    return allowed;
  });
  const guard2 = mock(() => activeGeneration === 2 && authorized);
  const done1 = mock();
  const done2 = mock();
  let currentGuard: () => boolean = guard1;
  let currentDone = done1;
  const initializing = init(csrfPath);
  const login = startConditionalPasskeyLogin(projectBase, 'transaction', () => ({
    canSubmit: currentGuard,
    done: currentDone,
  }));
  live.push(login);

  // Wait for the checks at arm time, after the support probe, and before the CSRF wait.
  await waitFor(() => guard1.mock.calls.length >= 3);
  expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([csrfPath]);
  activeGeneration = 0;
  currentGuard = () => false;
  focus.dispatchEvent(new Event('blur'));
  focus.dispatchEvent(new Event('focus'));
  activeGeneration = 2;
  currentGuard = guard2;
  currentDone = done2;
  login.retryWaiting();
  expect(guard2).not.toHaveBeenCalled();
  expect(rejectedGuard1).not.toHaveBeenCalled();

  csrf.resolve(Response.json({ csrf: 'shared-token' }));
  await initializing;
  await waitFor(() => guard2.mock.calls.length > 0);
  expect(rejectedGuard1).toHaveBeenCalledTimes(1);

  if (authorized) {
    await waitFor(() => done2.mock.calls.length === 1);
    expect(done2).toHaveBeenCalledWith({ review: 'review' });
    expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([csrfPath, startPath, finishPath]);
  } else {
    expect(done2).not.toHaveBeenCalled();
    expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([csrfPath]);
  }
  expect(done1).not.toHaveBeenCalled();
});

test('aborting an assertion waiting on CSRF leaves initialization running for another assertion', async () => {
  const csrfPath = '/api/project/csrf';
  const startPath = '/api/project/passkeys/assert/start';
  const finishPath = '/api/project/passkeys/assert/finish';
  const csrf = Promise.withResolvers<Response>();
  fetchApi.mockImplementation(async path => {
    if (path === csrfPath) return csrf.promise;
    return Response.json(path === startPath ? request : { review: 'review' });
  });
  const initializing = init(csrfPath);
  const controller = new AbortController();
  const aborted = assertKey('/api/project', { signal: controller.signal });
  const continuing = assertKey('/api/project');
  const paths = () => fetchApi.mock.calls.map(([path]) => path);
  try {
    controller.abort();
    const result = await Promise.race([
      aborted.catch(error => error),
      Bun.sleep(500).then(() => 'still waiting for CSRF'),
    ]);
    expect(result).toBeInstanceOf(PasskeyAbortedError);
    expect(paths()).toEqual([csrfPath]);
    expect(get).not.toHaveBeenCalled();
  } finally {
    csrf.resolve(Response.json({ csrf: 'shared-token' }));
    await Promise.allSettled([initializing, aborted, continuing]);
  }
  await expect(continuing).resolves.toEqual({ review: 'review' });
  expect(paths()).toEqual([csrfPath, startPath, finishPath]);
  expect(fetchApi.mock.calls[1][1].headers).toMatchObject({ 'X-CSRF-Token': 'shared-token' });
  expect(get).toHaveBeenCalledTimes(1);
});

test('effect cleanup before the StrictMode remount yields one start', async () => {
  const cleanup = start().abort();
  const remounted = start();
  await cleanup;
  await waitFor(() => remounted.done.mock.calls.length > 0);
  expect(fetchApi.mock.calls.filter(([path]) => path.endsWith('/start'))).toHaveLength(1);
  expect(remounted.done).toHaveBeenCalledWith({ review: 'review' });
});

test('aborting conditional login settles while the capability probe is pending', async () => {
  const probe = mock(() => new Promise<boolean>(() => {}));
  install('PublicKeyCredential', class extends TestPublicKeyCredential {
    static isConditionalMediationAvailable = probe;
  });
  const login = startConditionalPasskeyLogin(base, 'transaction', () => ({ done: mock() }));
  try {
    await waitFor(() => probe.mock.calls.length === 1);
  } finally {
    expect(await Promise.race([
      login.abort().then(() => true),
      Bun.sleep(500).then(() => false),
    ])).toBe(true);
  }
  expect(fetchApi).not.toHaveBeenCalled();
});

test('starts only when visible, rearms on focus after expiry, and awaits abort settlement', async () => {
  visibility.hidden = true;
  let settled = 0;
  get.mockImplementation(({ signal }) => new Promise((_, reject) => {
    signal?.addEventListener('abort', () => {
      setTimeout(() => {
        settled++;
        reject(signal.reason);
      }, 5);
    }, { once: true });
  }));
  const login = start(30);
  login.rearmOnFocus();
  await Bun.sleep(10);
  expect(fetchApi).not.toHaveBeenCalled();
  visibility.hidden = false;
  visibility.dispatchEvent(new Event('visibilitychange'));
  await waitFor(() => get.mock.calls.length === 1);
  login.rearmOnFocus();
  await waitFor(() => settled === 1);
  expect(get).toHaveBeenCalledTimes(1);
  login.rearmOnFocus();
  await waitFor(() => get.mock.calls.length === 2);
  await login.abort();
  expect(settled).toBe(2);
  get.mockImplementation(async () => new TestPublicKeyCredential());
  await assertKey(base);
  expect(get.mock.calls[2][0].mediation).toBeUndefined();
  expect(login.onError).not.toHaveBeenCalled();
});

test('rate-limited starts stay silent and do not rearm', async () => {
  fetchApi.mockImplementation(async () => Response.json({ error: 'rate_limit' }, { status: 429 }));
  const login = start(50);
  await waitFor(() => fetchApi.mock.calls.length > 0);
  await Bun.sleep(60);
  login.rearmOnFocus();
  await Bun.sleep(10);
  expect(fetchApi).toHaveBeenCalledTimes(1);
  expect(get).not.toHaveBeenCalled();
  expect(login.onError).not.toHaveBeenCalled();
});

test('re-enabling conditional login on the same rate-limited view sends no new assertion start', async () => {
  fetchApi.mockImplementation(async () => Response.json({ error: 'try_again_later' }, { status: 429 }));
  const login = createConditionalPasskeyLogin(() => ({ done: mock() }));
  let cleanup = login.sync(base, true, 'transaction');
  try {
    await waitFor(() => fetchApi.mock.calls.length === 1);
    cleanup();
    cleanup = login.sync(base, false, 'transaction');
    login.rearmOnFocus();
    await Bun.sleep(0);
    expect(fetchApi).toHaveBeenCalledTimes(1);

    cleanup();
    cleanup = login.sync(base, true, 'transaction');
    login.rearmOnFocus();
    await Bun.sleep(0);
    expect(fetchApi).toHaveBeenCalledTimes(1);

    cleanup();
    cleanup = login.sync(base, true, 'other-transaction');
    await waitFor(() => fetchApi.mock.calls.length === 2);
    expect(fetchApi.mock.calls.map(([path]) => path)).toEqual(Array(2).fill(base + '/passkeys/assert/start'));
    expect(get).not.toHaveBeenCalled();
  } finally {
    cleanup();
  }
});

test('rate-limits the same transaction when a 429 body is still pending at abort', async () => {
  const bodyRead = Promise.withResolvers<void>();
  fetchApi.mockImplementationOnce(async (_path, { signal }) => {
    const body = new ReadableStream({
      start(controller) {
        signal?.addEventListener('abort', () => controller.error(signal.reason), { once: true });
      },
      pull() {
        bodyRead.resolve();
      },
    }, { highWaterMark: 0 });
    return new Response(body, { status: 429, headers: { 'Content-Type': 'application/json' } });
  });
  const login = createConditionalPasskeyLogin(() => ({ done: mock() }));
  let cleanup = login.sync(base, true, 'tx');
  try {
    await bodyRead.promise;
    const signal = fetchApi.mock.calls[0][1].signal;
    cleanup();
    cleanup = login.sync(base, false, 'tx');
    expect(signal?.aborted).toBe(true);

    cleanup();
    cleanup = login.sync(base, true, 'tx');
    await Bun.sleep(0);
    expect(fetchApi.mock.calls.map(([path]) => path)).toEqual([base + '/passkeys/assert/start']);
  } finally {
    cleanup();
  }
});

test('calls onError after getting a credential and keeps background cancellations silent', async () => {
  get.mockImplementationOnce(async () => { throw new DOMException('Dismissed', 'NotAllowedError'); });
  const cancelled = start();
  await waitFor(() => get.mock.calls.length > 0);
  await cancelled.abort();
  expect(cancelled.onError).not.toHaveBeenCalled();
  fetchApi.mockImplementation(async path => path.endsWith('/start')
    ? Response.json(request)
    : Response.json({ error: 'passkey_invalid' }, { status: 400 }));
  const failed = start();
  await waitFor(() => failed.onError.mock.calls.length > 0);
  expect(failed.onError).toHaveBeenCalledWith(expect.objectContaining({ message: 'passkey_invalid' }));
  expect(failed.done).not.toHaveBeenCalled();
  expect(isPasskeyPreferred()).toBe(false);
});

test('surfaces a completion callback failure after the assertion succeeds', async () => {
  const failure = new Error('Destination unavailable');
  const done = mock(async () => { throw failure; });
  const onError = mock();
  live.push(startConditionalPasskeyLogin(base, undefined, () => ({ done, onError })));
  await waitFor(() => onError.mock.calls.length > 0);
  expect(done).toHaveBeenCalledTimes(1);
  expect(onError).toHaveBeenCalledWith(failure);
  expect(isPasskeyPreferred()).toBe(true);
});
