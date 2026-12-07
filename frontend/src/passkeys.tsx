import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  Callout,
  Field,
  Form,
  Icon,
  raceAbort,
} from './shared';

export type Challenge<T> = { id: string; publicKey: T };
export type SessionContext = { account_id: string; current_session_id: string };

export function hasPasskeySupport() {
  return (
    typeof window !== 'undefined' && window.isSecureContext &&
    typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.prototype.toJSON === 'function' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
  );
}

export class PasskeyAbortedError extends Error {
  constructor() {
    super('passkey_aborted');
    this.name = 'PasskeyAbortedError';
  }
}

const PASSKEY_PREFERENCE_KEY = 'signstead.passkey_preferred';

export function isPasskeyPreferred(): boolean {
  try {
    return typeof localStorage !== 'undefined' && localStorage.getItem(PASSKEY_PREFERENCE_KEY) === '1';
  } catch {
    return false;
  }
}

export function markPasskeyPreferred(): void {
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(PASSKEY_PREFERENCE_KEY, '1');
  } catch {}
}

export function clearPasskeyPreferred(): void {
  try {
    if (typeof localStorage !== 'undefined') localStorage.removeItem(PASSKEY_PREFERENCE_KEY);
  } catch {}
}

export async function hasConditionalPasskeySupport(): Promise<boolean> {
  return hasPasskeySupport() &&
    typeof PublicKeyCredential.isConditionalMediationAvailable === 'function' &&
    await PublicKeyCredential.isConditionalMediationAvailable();
}

function checkAborted(signal?: AbortSignal) {
  if (signal?.aborted) throw new PasskeyAbortedError();
}

export async function credential(action: () => Promise<Credential | null>, signal?: AbortSignal) {
  checkAborted(signal);
  try {
    const result = await action();
    checkAborted(signal);
    if (result instanceof PublicKeyCredential) return result.toJSON();
  } catch (error) {
    checkAborted(signal);
    if (!(error instanceof DOMException)) throw error;
    if (error.name === 'InvalidStateError') throw new ApiError(400, 'passkey_duplicate');
  }
  throw new ApiError(400, 'passkey_cancelled');
}

export async function assertKey(
  base: string,
  {
    email,
    reauthenticate = false,
    context,
    before,
    websiteTransaction,
    canSubmit,
    canFinish,
    signal,
    mediation,
    refreshCsrf,
    onStartStatus,
    onCredentialObtained,
  }: {
    email?: string;
    reauthenticate?: boolean;
    context?: Partial<SessionContext>;
    before?: () => Promise<unknown>;
    websiteTransaction?: string;
    canSubmit?: () => boolean;
    canFinish?: () => boolean;
    signal?: AbortSignal;
    mediation?: CredentialMediationRequirement;
    refreshCsrf?: boolean;
    onStartStatus?: (status: number) => void;
    onCredentialObtained?: () => void;
  } = {},
) {
  const options = { isCurrent: canSubmit, signal, refreshCsrf };
  try {
    checkAborted(signal);
    const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
      base + '/passkeys/assert/start',
      { email, reauthenticate, ...context },
      { ...options, onStatus: onStartStatus },
    );
    checkAborted(signal);
    await before?.();
    checkAborted(signal);
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
    const assertion = await credential(() => navigator.credentials.get({
      publicKey,
      ...(mediation ? { mediation } : {}),
      ...(signal ? { signal } : {}),
    }), signal);
    checkAborted(signal);
    onCredentialObtained?.();
    checkAborted(signal);
    let sessionId: string | undefined;
    const result = await api<{ review: string } | undefined>(base + '/passkeys/assert/finish', {
      id: request.id,
      credential: assertion,
      ...context,
      website_transaction: websiteTransaction,
    }, {
      ...options,
      isCurrent: canFinish ?? canSubmit,
      expectedStatus: reauthenticate ? 204 : undefined,
      onHeaders: headers => { sessionId = headers.get('x-signstead-session-id') ?? undefined; },
    });
    markPasskeyPreferred();
    return sessionId ? { review: result?.review ?? '', sessionId } : result;
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') checkAborted(signal);
    throw error;
  }
}

export const CONDITIONAL_CEREMONY_TTL_MS = 285_000;

type LoginCallbacks = {
  canSubmit?: () => boolean;
  canFinish?: () => boolean;
  done: (result?: { review: string; sessionId?: string }) => void | Promise<void>;
  onError?: (error: unknown) => void;
  ttlMs?: number;
};

export function startConditionalPasskeyLogin(
  base: string,
  websiteTransaction: string | undefined,
  callbacks: () => LoginCallbacks,
  rateLimit?: { isLimited: () => boolean; markLimited: () => void },
) {
  let phase: 'waiting_visible' | 'active' | 'expired' | 'rate_limited' | 'aborted' | 'finished' = 'waiting_visible';
  let controller: AbortController | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let pending = Promise.resolve();
  const arm = () => {
    if (rateLimit?.isLimited() || document.hidden || (phase !== 'waiting_visible' && phase !== 'expired')) return;
    const canStart = callbacks().canSubmit;
    if (canStart?.() === false) return;
    phase = 'active';
    const attempt = new AbortController();
    const { signal } = attempt;
    controller = attempt;
    const previous = pending;
    pending = Promise.resolve().then(async () => {
      await previous;
      if (signal.aborted) return;
      let obtained = false;
      try {
        if (!await raceAbort(hasConditionalPasskeySupport(), signal) || signal.aborted) return;
        if (canStart?.() === false) {
          phase = 'waiting_visible';
          queueMicrotask(retryWaiting);
          return;
        }
        timer = setTimeout(() => {
          phase = 'expired';
          attempt.abort();
        }, callbacks().ttlMs ?? CONDITIONAL_CEREMONY_TTL_MS);
        const result = await assertKey(base, {
          websiteTransaction,
          canSubmit: () => canStart?.() !== false,
          canFinish: () => (callbacks().canFinish ?? callbacks().canSubmit)?.() !== false,
          signal,
          mediation: 'conditional',
          refreshCsrf: false,
          onStartStatus: status => {
            if (status === 429) {
              phase = 'rate_limited';
              rateLimit?.markLimited();
            }
          },
          onCredentialObtained: () => {
            obtained = true;
            clearTimeout(timer);
          },
        });
        if (!signal.aborted && (callbacks().canFinish ?? callbacks().canSubmit)?.() !== false) await callbacks().done(result);
      } catch (error) {
        if (!obtained && error instanceof ApiError && error.status === 429) {
          phase = 'rate_limited';
          rateLimit?.markLimited();
          return;
        }
        if (signal.aborted || error instanceof PasskeyAbortedError || (error instanceof DOMException && error.name === 'AbortError')) return;
        if (!obtained && error instanceof ApiError && error.message === 'security_session_changed') {
          phase = 'waiting_visible';
          queueMicrotask(retryWaiting);
          return;
        }
        if (obtained) callbacks().onError?.(error);
      } finally {
        clearTimeout(timer);
        if (phase === 'active' && controller === attempt) phase = 'finished';
      }
    });
  };
  const retryWaiting = () => {
    if (phase === 'waiting_visible') arm();
  };
  const abort = async () => {
    phase = 'aborted';
    document.removeEventListener('visibilitychange', retryWaiting);
    window.removeEventListener('focus', retryWaiting);
    clearTimeout(timer);
    controller?.abort();
    await pending.catch(() => {});
  };
  document.addEventListener('visibilitychange', retryWaiting);
  window.addEventListener('focus', retryWaiting);
  arm();
  return { abort, rearmOnFocus: arm, retryWaiting };
}

export function createConditionalPasskeyLogin(callbacks: () => LoginCallbacks) {
  let rateLimitedView: string | null = null;
  let controls: ReturnType<typeof startConditionalPasskeyLogin> | null = null;

  const sync = (base: string, enabled: boolean, websiteTransaction?: string) => {
    if (!enabled) return () => {};
    const viewKey = base + '\0' + (websiteTransaction ?? '');
    const login = startConditionalPasskeyLogin(base, websiteTransaction, callbacks, {
      isLimited: () => rateLimitedView === viewKey,
      markLimited: () => { rateLimitedView = viewKey; },
    });
    controls = login;
    return () => {
      if (controls === login) controls = null;
      void login.abort();
    };
  };

  return {
    sync,
    retryWaiting: () => controls?.retryWaiting(),
    abort: () => controls?.abort() ?? Promise.resolve(),
    rearmOnFocus: () => controls?.rearmOnFocus(),
  };
}

export function useConditionalPasskeyLogin({
  base, enabled, websiteTransaction, ...loginCallbacks
}: LoginCallbacks & {
  base: string;
  enabled: boolean;
  websiteTransaction?: string;
}) {
  const callbacks = useRef(loginCallbacks);
  callbacks.current = loginCallbacks;
  const [login] = useState(() => createConditionalPasskeyLogin(() => callbacks.current));
  useEffect(() => login.sync(base, enabled, websiteTransaction), [login, base, enabled, websiteTransaction]);
  useEffect(() => login.retryWaiting());
  return login;
}

export function PasskeyLogin({
  base,

  done,
  disabled = false,
  canSubmit,
  canFinish,
  websiteTransaction,
  preferred = false,
  beforeAssert,
  error,
  onClearError,
}: {
  base: string;

  done: LoginCallbacks['done'];
  disabled?: boolean;
  canSubmit?: () => boolean;
  canFinish?: () => boolean;
  websiteTransaction?: string;
  preferred?: boolean;
  beforeAssert?: () => void | Promise<void>;
  error?: unknown;
  onClearError?: () => void;
}) {
  const { formatError, t } = useI18n();

  const [withEmail, setWithEmail] = useState(false);

  if (!hasPasskeySupport()) return null;

  return (
    <div className="btn-stack">
      {Boolean(error) && <Callout tone="danger" role="alert">{formatError(error)}</Callout>}
      <Form
        variant={preferred ? 'primary' : 'secondary'}
        fullWidth
        submitIcon="passkey"
        disabled={disabled}
        submit={t('signInWithAPasskey')}
        action={async () => {
          onClearError?.();
          await beforeAssert?.();
          if (canSubmit && !canSubmit()) return;
          await done(await assertKey(base, { websiteTransaction, canSubmit, canFinish }));
        }}
      />

      <button
        type="button"
        className="quiet-disclosure-btn"
        disabled={disabled}
        aria-expanded={withEmail}
        onClick={() => setWithEmail(v => !v)}
      >
        <Icon name={withEmail ? 'chevron-down' : 'chevron-right'} size={15} />
        {t('useEmailWithAPasskey')}
      </button>

      {withEmail && (
        <div className="surface-inset">
          <p className="field-help">
            {t('useThisIfYourSecurityKeyOrBrowserRequiresYour')}
          </p>
          <Form
            variant="secondary"
            fullWidth
            submitIcon="passkey"
            disabled={disabled}
            submit={t('continueWithPasskey')}
            action={async fields => {
              onClearError?.();
              await beforeAssert?.();
              if (canSubmit && !canSubmit()) return;
              await done(
                await assertKey(base, {
                  email: fields['passkey-email'],
                  websiteTransaction,
                  canSubmit,
                  canFinish,
                }),
              );
            }}
          >
            <Field
              name="passkey-email"
              type="email"
              label={t('passkeyEmail')}
              autocomplete="username"
              placeholder="alex@example.org"
            />
          </Form>
        </div>
      )}
    </div>
  );
}

export function ConfirmPasskey({
  base,
  sessionId,
  canSubmit,
  onError,
  done,
  fullWidth = false,
  size = 'md',
  variant = 'secondary',
}: {
  base: string;
  sessionId?: string;
  canSubmit?: () => boolean;
  onError?: (error: unknown) => void | Promise<void>;
  done: () => void | Promise<void>;
  fullWidth?: boolean;
  size?: 'md' | 'sm';
  variant?: 'primary' | 'secondary';
}) {
  const { t } = useI18n();
  if (!hasPasskeySupport()) return null;
  return (
    <Form
      variant={variant}
      size={size}
      fullWidth={fullWidth}
      submitIcon="passkey"
      submit={t('confirmWithAPasskey')}
      action={async () => {
        try {
          await assertKey(base, { reauthenticate: true, context: sessionId ? { current_session_id: sessionId } : undefined, canSubmit });
        } catch (error) {
          await onError?.(error);
          throw error;
        }
        if (canSubmit && !canSubmit()) return;
        await done();
      }}
    />
  );
}
