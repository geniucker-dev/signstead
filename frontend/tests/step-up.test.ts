import { expect, test } from 'bun:test';
import { assertKey } from '../src/passkeys';
import { confirmStepUpPassword } from '../src/reauth';
import { api, ApiError, createStepUpReauth, init, ReauthCancelledError } from '../src/shared';

const recentLogin = () => new ApiError(400, 'recent_login_required');

function stepUp(onPrompt?: () => void) {
  let sessionId = 'session-a';
  let mounted = true;
  let state = { open: false, generation: 0 };
  let notifications = 0;
  const controller = createStepUpReauth(
    () => sessionId,
    () => mounted,
    next => {
      state = next;
      if (next.open) onPrompt?.();
    },
    () => { notifications++; },
  );
  const calls: string[] = [];
  function write(replayError?: Error) {
    return controller.withReauth(async ({ sessionId, isCurrent }) => {
      expect(isCurrent()).toBe(true);
      calls.push(sessionId);
      if (calls.length === 1) throw recentLogin();
      if (replayError) throw replayError;
      return 'written';
    });
  }
  return {
    ...controller,
    write,
    calls,
    get state() { return state; },
    get notifications() { return notifications; },
    changeSession() { sessionId = 'session-b'; controller.cancelIfSessionChanged(); },
    unmount() { mounted = false; controller.cancel(); },
  };
}

test.each(['password', 'passkey'])('%s completion consumes one generation and replays once', async () => {
  const flow = stepUp();
  const result = flow.write();
  await Promise.resolve();
  const { generation } = flow.state;
  expect(flow.isActive(generation)).toBe(true);
  flow.complete(generation);
  flow.complete(generation);
  expect(flow.isActive(generation)).toBe(false);
  expect(await result).toBe('written');
  expect(flow.notifications).toBe(1);
  expect(flow.calls).toEqual(['session-a', 'session-a']);
});

test('coalesces requests and ignores stale settlement after opening a new generation', async () => {
  const flow = stepUp();
  const first = flow.requestReauth('session-a');
  expect(flow.requestReauth('session-a')).toBe(first);
  const stale = flow.state.generation;
  flow.cancel(stale);
  expect(await first).toBe(false);
  const second = flow.requestReauth('session-a');
  flow.complete(stale);
  flow.cancel(stale);
  expect(flow.state.open).toBe(true);
  flow.complete(flow.state.generation);
  expect(await second).toBe(true);
});

test.each(['cancel', 'changeSession', 'unmount'] as const)('%s abandons pending confirmation without replay', async mode => {
  const flow = stepUp();
  const result = flow.write();
  await Promise.resolve();
  expect(flow.state.open).toBe(true);
  flow[mode]();
  flow.complete(flow.state.generation);
  await expect(result).rejects.toBeInstanceOf(ReauthCancelledError);
  expect(flow.calls).toEqual(['session-a']);
  expect(flow.notifications).toBe(0);
});

test('rejects a stale expected session before calling the write', async () => {
  const flow = stepUp();
  flow.changeSession();
  await expect(flow.withReauth(async () => flow.calls.push('sent'), { sessionId: 'session-a' }))
    .rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
  expect(flow.calls).toEqual([]);
});

test('checks the session again after confirmation and before replay', async () => {
  const flow = stepUp();
  const result = flow.write();
  await Promise.resolve();
  flow.complete(flow.state.generation);
  flow.changeSession();
  await expect(result).rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
  expect(flow.calls).toEqual(['session-a']);
});

test.each([
  ['a server error', new ApiError(500, 'recent_login_required')],
  ['a network error', new TypeError('network')],
  ['a conflict', new ApiError(409, 'conflict')],
] as const)('does not prompt or retry after %s', async (_name, error) => {
    const flow = stepUp();
    let sends = 0;
    await expect(flow.withReauth(async () => { sends++; throw error; })).rejects.toBe(error);
    expect(flow.state.open).toBe(false);
    expect(sends).toBe(1);
});

test.each([
  ['a conflict', new ApiError(409, 'conflict')],
  ['recent login required', recentLogin()],
] as const)('surfaces %s from replay without looping', async (_name, error) => {
  const flow = stepUp();
  const result = flow.write(error);
  await Promise.resolve();
  flow.complete(flow.state.generation);
  await expect(result).rejects.toBe(error);
  expect(flow.state.open).toBe(false);
  expect(flow.calls).toEqual(['session-a', 'session-a']);
});

test('discarding an in-flight delivery leaves a newer confirmation open', async () => {
  const flow = stepUp();
  const response = Promise.withResolvers<never>();
  let attemptCurrent = true;
  let discarded = false;
  const resultA = flow.withReauth(async () => {
    flow.calls.push('A');
    try {
      await response.promise;
    } catch (error) {
      if (!attemptCurrent) {
        discarded = true;
        throw new ReauthCancelledError();
      }
      throw error;
    }
  }, { isValid: () => !discarded });
  attemptCurrent = false;
  let attemptsB = 0;
  const resultB = flow.withReauth(async () => {
    flow.calls.push('B');
    if (++attemptsB === 1) throw recentLogin();
    return 'delivered';
  });
  await Promise.resolve();
  const { generation } = flow.state;
  expect(flow.isActive(generation)).toBe(true);

  response.reject(recentLogin());
  await expect(resultA).rejects.toBeInstanceOf(ReauthCancelledError);
  expect(flow.isActive(generation)).toBe(true);
  flow.complete(generation);
  expect(await resultB).toBe('delivered');
  expect(flow.calls).toEqual(['A', 'B', 'B']);
});

test('a stale request with cold CSRF sends no GET or write', async () => {
  const originalFetch = globalThis.fetch;
  const requests: string[] = [];
  globalThis.fetch = (async (path: string) => {
    requests.push(path);
    return Response.json({ csrf: 'test-csrf' });
  }) as typeof fetch;
  try {
    for (const body of [undefined, { name: 'Test' }]) {
      await expect(api('/api/project/admin/resources', body, { isCurrent: () => false }))
        .rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
    }
    expect(requests).toEqual([]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

function deferCsrfLock() {
  const originalLocks = Object.getOwnPropertyDescriptor(navigator, 'locks');
  const originalFetch = globalThis.fetch;
  const lock = Promise.withResolvers<void>();
  const lockNames: string[] = [];
  const requests: string[] = [];
  Object.defineProperty(navigator, 'locks', {
    configurable: true,
    value: {
      async request<T>(name: string, callback: () => Promise<T>) {
        lockNames.push(name);
        await lock.promise;
        return callback();
      },
    },
  });
  globalThis.fetch = (async (path: string) => {
    requests.push(path);
    return path.endsWith('/csrf')
      ? Response.json({ csrf: 'test-csrf' })
      : new Response(null, { status: 204 });
  }) as typeof fetch;
  return {
    grant: () => lock.resolve(),
    lockNames,
    requests,
    restore() {
      globalThis.fetch = originalFetch;
      if (originalLocks) Object.defineProperty(navigator, 'locks', originalLocks);
      else Reflect.deleteProperty(navigator, 'locks');
    },
  };
}

test('cancelling the sole caller before the CSRF lock is granted sends no requests', async () => {
  const lock = deferCsrfLock();
  try {
    let current = true;
    const result = api('/api/project/admin/resources', { name: 'Test' }, { isCurrent: () => current });
    expect(lock.lockNames).toEqual(['signstead-csrf']);
    expect(lock.requests).toEqual([]);

    current = false;
    lock.grant();
    await expect(result).rejects.toBeInstanceOf(ApiError);
    await expect(result).rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
    expect(lock.requests).toEqual([]);
  } finally {
    lock.restore();
  }
});

test('a current caller can share a queued CSRF lock with a cancelled caller', async () => {
  const lock = deferCsrfLock();
  try {
    let currentA = true;
    const pathA = '/api/console/projects/a';
    const pathB = '/api/console/projects/b';
    const resultA = api(pathA, { name: 'A' }, { isCurrent: () => currentA });
    const resultB = api(pathB, { name: 'B' }, { isCurrent: () => true, expectedStatus: 204 });
    expect(lock.lockNames).toEqual(['signstead-csrf']);
    expect(lock.requests).toEqual([]);

    currentA = false;
    lock.grant();
    const [stale, current] = await Promise.allSettled([resultA, resultB]);
    expect(stale).toMatchObject({
      status: 'rejected',
      reason: { status: 409, message: 'security_session_changed' },
    });
    expect(current.status).toBe('fulfilled');
    expect(lock.requests).toEqual(['/api/console/csrf', pathB]);
  } finally {
    lock.restore();
  }
});

test('cancellation during CSRF initialization sends only the CSRF request', async () => {
  const originalFetch = globalThis.fetch;
  const csrf = Promise.withResolvers<Response>();
  const requests: string[] = [];
  globalThis.fetch = (async (path: string) => {
    requests.push(path);
    return csrf.promise;
  }) as typeof fetch;
  try {
    let current = true;
    const result = api('/api/project/admin/resources', { name: 'Test' }, { isCurrent: () => current });
    expect(requests).toEqual(['/api/project/csrf']);
    current = false;
    csrf.resolve(Response.json({ csrf: 'test-csrf' }));
    await expect(result).rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
    expect(requests).toEqual(['/api/project/csrf']);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('cached CSRF still checks that a write is current before fetch', async () => {
  const fetchBefore = globalThis.fetch;
  const requests: string[] = [];
  globalThis.fetch = (async (path: string) => {
    requests.push(path);
    return Response.json({ csrf: 'test-csrf' });
  }) as typeof fetch;
  try {
    await init('/api/console/csrf');
    await expect(api('/api/console/projects', { name: 'Test' }, {
      deliverySession: 'session-a',
      isCurrent: () => false,
    })).rejects.toMatchObject({ status: 409, message: 'security_session_changed' });
    expect(requests).toEqual(['/api/console/csrf']);
  } finally {
    globalThis.fetch = fetchBefore;
  }
});

test('freezes the initial write before CSRF resolves and replays the same bytes once', async () => {
  const originalFetch = globalThis.fetch;
  const originalWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const requests: { path: string; init?: RequestInit }[] = [];
  const csrf = Promise.withResolvers<Response>();
  Object.defineProperty(globalThis, 'window', { configurable: true, value: new EventTarget() });
  globalThis.fetch = (async (path: string, init?: RequestInit) => {
    if (path.endsWith('/csrf')) return csrf.promise;
    requests.push({ path, init });
    return requests.length === 1
      ? Response.json({ error: 'recent_login_required' }, { status: 400 })
      : new Response(null, { status: 204 });
  }) as typeof fetch;
  try {
    let onPrompt!: () => void;
    const prompted = new Promise<void>(resolve => { onPrompt = resolve; });
    const flow = stepUp(onPrompt);
    const payload = { host: 'example.org', revision: 'revision-1' };
    const originalPayload = { ...payload };
    const refresh = init('/api/console/csrf');
    let sends = 0;
    const result = flow.withReauth(({ sessionId, isCurrent }) =>
      api('/api/console/projects/test/domain/bind', sends++ === 0 ? payload : originalPayload,
        { deliverySession: sessionId, isCurrent }));
    payload.host = 'changed.example.org';
    csrf.resolve(Response.json({ csrf: 'test-csrf' }));
    await refresh;
    await prompted;
    expect(flow.state.open).toBe(true);
    flow.complete(flow.state.generation);
    flow.complete(flow.state.generation);
    await result;
    expect(requests).toHaveLength(2);
    expect(requests[1]).toEqual(requests[0]);
    expect(requests[1].init?.headers).toMatchObject({ 'X-Signstead-Delivery-Session': 'session-a' });
    expect(requests[1].init?.body).toBe(JSON.stringify(originalPayload));
  } finally {
    globalThis.fetch = originalFetch;
    if (originalWindow) Object.defineProperty(globalThis, 'window', originalWindow);
    else Reflect.deleteProperty(globalThis, 'window');
  }
});

test.each([
  ['password', {}],
  ['password', { error: 'server_error' }],
  ['passkey', {}],
  ['passkey', { error: 'server_error' }],
] as const)('%s confirmation rejects HTTP 200 with %j without completing or replaying', async (method, body) => {
  const originalFetch = globalThis.fetch;
  const originalPasskey = Object.getOwnPropertyDescriptor(globalThis, 'PublicKeyCredential');
  const originalCredentials = Object.getOwnPropertyDescriptor(navigator, 'credentials');
  const requests: string[] = [];
  class TestPasskey {
    static parseRequestOptionsFromJSON(options: unknown) { return options; }
    toJSON() { return { id: 'test-credential' }; }
  }
  Object.defineProperty(globalThis, 'PublicKeyCredential', { configurable: true, value: TestPasskey });
  Object.defineProperty(navigator, 'credentials', {
    configurable: true,
    value: { get: async () => new TestPasskey() },
  });
  const base = '/api/console';
  const password = base + '/reauthenticate';
  const start = base + '/passkeys/assert/start';
  const finish = base + '/passkeys/assert/finish';
  globalThis.fetch = (async (path: string) => {
    if (path.endsWith('/csrf')) return Response.json({ csrf: 'test-csrf' });
    requests.push(path);
    if (path === start) return Response.json({ id: 'challenge', publicKey: {} });
    expect(path).toBe(method === 'password' ? password : finish);
    return Response.json(body, { status: 200 });
  }) as typeof fetch;
  try {
    const flow = stepUp();
    const result = flow.write();
    await Promise.resolve();
    const { generation } = flow.state;
    const canSubmit = () => flow.isActive(generation);
    const confirm = async () => {
      if (method === 'password') {
        await api(password, { password: 'test' }, { isCurrent: canSubmit, expectedStatus: 204 });
      } else {
        await assertKey(base, { reauthenticate: true, canSubmit });
      }
      flow.complete(generation);
    };
    await expect(confirm()).rejects.toMatchObject({ status: 200, message: 'unexpected_response' });
    expect(requests).toEqual(method === 'password' ? [password] : [start, finish]);
    expect(flow.isActive(generation)).toBe(true);
    expect(flow.notifications).toBe(0);
    expect(flow.calls).toEqual(['session-a']);
    flow.cancel(generation);
    await expect(result).rejects.toBeInstanceOf(ReauthCancelledError);
  } finally {
    globalThis.fetch = originalFetch;
    if (originalPasskey) Object.defineProperty(globalThis, 'PublicKeyCredential', originalPasskey);
    else Reflect.deleteProperty(globalThis, 'PublicKeyCredential');
    if (originalCredentials) Object.defineProperty(navigator, 'credentials', originalCredentials);
    else Reflect.deleteProperty(navigator, 'credentials');
  }
});

test.each([
  [409, 'security_session_changed'],
  [401, 'authentication_required'],
] as const)('ignores a late password rejection with status %i after cancellation', async (status, code) => {
  const originalFetch = globalThis.fetch;
  const sent = Promise.withResolvers<void>();
  const response = Promise.withResolvers<Response>();
  globalThis.fetch = (async (path: string) => {
    if (path.endsWith('/csrf')) return Response.json({ csrf: 'test-csrf' });
    sent.resolve();
    return response.promise;
  }) as typeof fetch;
  try {
    const flow = stepUp();
    const first = flow.requestReauth('session-a');
    const stale = flow.state.generation;
    const contextErrors: ApiError[] = [];
    const confirmation = confirmStepUpPassword('/api/console', { password: 'test' },
      () => flow.isActive(stale),
      error => {
        contextErrors.push(error);
        flow.cancel(stale);
        return true;
      },
      () => flow.complete(stale));
    await sent.promise;
    flow.cancel(stale);
    expect(await first).toBe(false);
    const second = flow.requestReauth('session-a');
    const current = flow.state.generation;

    response.resolve(Response.json({ error: code }, { status }));
    await expect(confirmation).rejects.toBeInstanceOf(ReauthCancelledError);
    expect(contextErrors).toEqual([]);
    expect(flow.isActive(current)).toBe(true);
    flow.complete(current);
    expect(await second).toBe(true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
