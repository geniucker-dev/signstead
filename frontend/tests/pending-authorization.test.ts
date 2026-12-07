import { afterEach, expect, mock, spyOn, test } from 'bun:test';
import { pendingAuthorizationGuards, watchPendingAuthorization } from '../src/pending-authorization';
import { ApiError } from '../src/shared';

const path = '/api/project/mcp/consent?transaction=test';
const cleanup: (() => void)[] = [];

afterEach(() => {
  for (const dispose of cleanup.splice(0).reverse()) dispose();
});

function install(name: 'document' | 'window', value: EventTarget) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { value, configurable: true });
  cleanup.push(() => {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else Reflect.deleteProperty(globalThis, name);
  });
}

function start() {
  const browser = new EventTarget();
  let focused = true;
  install('window', browser);
  install('document', Object.assign(new EventTarget(), { hidden: false, hasFocus: () => focused }));
  const fetchApi = spyOn(globalThis, 'fetch');
  fetchApi.mockImplementation(async () => Response.json({ status: 'consent' }));
  cleanup.push(() => fetchApi.mockRestore());

  type Request = { status: string };
  const preload = Promise.withResolvers<Request>();
  const checkedRequest = { current: undefined as Request | undefined };
  const canFinishRef = { current: false };
  const setError = mock((_error: unknown) => {});
  let request: Request | undefined;
  let checking = true;
  const controls = watchPendingAuthorization(path, () => preload.promise, checkedRequest, canFinishRef, {
    setRequest: next => { request = next; },
    setError,
    setChecking: next => { checking = next; },
  });
  cleanup.push(controls.dispose);

  return {
    ...controls, fetchApi, setError, preload,
    get checking() { return checking; },
    snapshot: () => pendingAuthorizationGuards(path, request, checkedRequest, canFinishRef),
    blur: () => {
      focused = false;
      browser.dispatchEvent(new Event('blur'));
    },
    focus: () => {
      focused = true;
      browser.dispatchEvent(new Event('focus'));
    },
  };
}

test('refresh waits for focus before allowing a new authorization submission', async () => {
  const authorization = start();
  authorization.preload.resolve({ status: 'login' });
  await authorization.preload.promise;
  expect(authorization.snapshot().canSubmit()).toBe(true);

  authorization.blur();
  authorization.refresh();
  expect(authorization.checking).toBe(true);
  expect(authorization.snapshot().canSubmit()).toBe(false);
  expect(authorization.fetchApi).not.toHaveBeenCalled();

  authorization.focus();
  await Bun.sleep(0);
  expect(authorization.fetchApi).toHaveBeenCalledTimes(1);
  expect(authorization.checking).toBe(false);
  expect(authorization.snapshot().canSubmit()).toBe(true);
});

test.each([500, 503])('a failed recheck (%i) revokes passkey finish permission retained on blur', async status => {
  const authorization = start();
  expect(authorization.snapshot().canFinishPasskey()).toBe(false);
  authorization.preload.resolve({ status: 'login' });
  await authorization.preload.promise;

  authorization.blur();
  const snapshot = authorization.snapshot();
  expect(snapshot.canSubmit()).toBe(false);
  expect(snapshot.canFinishPasskey()).toBe(true);

  authorization.fetchApi.mockResolvedValueOnce(Response.json({ error: 'server_error' }, { status }));
  authorization.focus();
  await Bun.sleep(0);
  expect(authorization.setError).toHaveBeenLastCalledWith(new ApiError(status, 'server_error'));
  expect(authorization.snapshot().canSubmit()).toBe(false);
  expect(snapshot.canFinishPasskey()).toBe(false);
});

test('a pre-blur submission remains invalid after focus loads a new request', async () => {
  const authorization = start();
  authorization.preload.resolve({ status: 'login' });
  await authorization.preload.promise;
  const { canSubmit } = authorization.snapshot();
  expect(canSubmit()).toBe(true);

  authorization.blur();
  expect(canSubmit()).toBe(false);
  authorization.focus();
  await Bun.sleep(0);
  expect(authorization.snapshot().canSubmit()).toBe(true);
  expect(canSubmit()).toBe(false);
});
