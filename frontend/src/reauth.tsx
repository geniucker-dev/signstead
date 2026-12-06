import { useEffect, useRef, useState } from 'react';
import { ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { assertKey, hasPasskeySupport, PasskeyAbortedError } from './passkeys';
import { api, ApiError, Callout, Form, Icon, PasswordField } from './shared';

export type ReauthBase = '/api/console' | '/api/project';

export function StepUpReauthDialog({ open, base, sessionId, hasPasskeys = false, canSubmit, onDone, onCancel }: {
  open: boolean;
  base: ReauthBase;
  sessionId?: string;
  hasPasskeys?: boolean;
  canSubmit?: () => boolean;
  onDone: () => void;
  onCancel: () => void;
}) {
  const { formatError, t } = useI18n();
  const passwordRef = useRef<HTMLInputElement>(null);
  const passkeyBtnRef = useRef<HTMLButtonElement>(null);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyError, setPasskeyError] = useState<unknown>();
  const [passkeyMissing, setPasskeyMissing] = useState(false);
  const attempt = useRef<{ controller: AbortController; pending: Promise<void> } | null>(null);
  const callbacks = useRef({ canSubmit, onDone, onCancel });
  callbacks.current = { canSubmit, onDone, onCancel };
  const available = hasPasskeys && hasPasskeySupport();
  const showPasskey = available && !passkeyMissing;

  async function abortPasskey() {
    const previous = attempt.current;
    previous?.controller.abort();
    await previous?.pending;
  }

  function runPasskeyAttempt(auto: boolean) {
    const previous = attempt.current;
    previous?.controller.abort();
    const controller = new AbortController();
    const { signal } = controller;
    const pending = Promise.resolve().then(async () => {
      await previous?.pending;
      if (signal.aborted) return;
      setPasskeyBusy(true);
      setPasskeyError(undefined);
      const isCurrent = () => !signal.aborted && callbacks.current.canSubmit?.() !== false;
      let obtained = false;
      try {
        await assertKey(base, {
          reauthenticate: true,
          context: sessionId ? { current_session_id: sessionId } : undefined,
          canSubmit: isCurrent,
          signal,
          onCredentialObtained: () => { obtained = true; },
        });
        if (isCurrent()) callbacks.current.onDone();
      } catch (error) {
        if (signal.aborted || error instanceof PasskeyAbortedError) return;
        if (error instanceof ApiError && error.message === 'passkey_missing') {
          setPasskeyMissing(true);
          requestAnimationFrame(() => {
            if (!signal.aborted) passwordRef.current?.focus();
          });
        } else if (auto) {
          requestAnimationFrame(() => {
            if (!signal.aborted && !(document.activeElement instanceof HTMLInputElement)) passkeyBtnRef.current?.focus();
          });
        }
        if (!auto || obtained) setPasskeyError(error);
      } finally {
        if (attempt.current?.controller === controller) setPasskeyBusy(false);
      }
    });
    attempt.current = { controller, pending };
  }

  useEffect(() => {
    setPasskeyBusy(false);
    setPasskeyError(undefined);
    setPasskeyMissing(false);
    if (open && available) runPasskeyAttempt(true);
    return () => {
      attempt.current?.controller.abort();
      attempt.current = null;
    };
  }, [open, base, sessionId, available]);

  function cancel() {
    attempt.current?.controller.abort();
    attempt.current = null;
    callbacks.current.onCancel();
  }

  return (
    <ModalDialog open={open} elevated narrow initialFocusRef={showPasskey ? passkeyBtnRef : passwordRef}
      onClose={cancel} title={t('confirmYourIdentity')}
      description={t(showPasskey ? 'stepUpModalDescription' : 'stepUpModalPasswordDescription')}
      footer={<button type="button" className="btn btn-secondary" onClick={cancel}>{t('cancel')}</button>}>
      <div className="form-stack">
        {showPasskey && (
          <button ref={passkeyBtnRef} type="button" className="btn btn-primary btn-full"
            disabled={passkeyBusy} onClick={() => runPasskeyAttempt(false)}>
            {passkeyBusy ? <span className="spinner" aria-hidden="true" /> : <Icon name="passkey" size={16} />}
            {t(passkeyBusy ? 'waitingForPasskey' : 'confirmWithAPasskey')}
          </button>
        )}
        {Boolean(passkeyError) && <Callout tone="danger" role="alert">{formatError(passkeyError)}</Callout>}
        {showPasskey && <div className="or-divider"><span>{t('orConfirmWithPassword')}</span></div>}
        <Form variant={showPasskey ? 'secondary' : 'primary'} fullWidth submit={t('confirmPassword')} action={async fields => {
          await abortPasskey();
          await api(base + '/reauthenticate', { password: fields.password, current_session_id: sessionId },
            { ...(canSubmit ? { isCurrent: canSubmit } : {}), expectedStatus: 204 });
          if (canSubmit && !canSubmit()) return;
          onDone();
        }}>
          <PasswordField id="step-up-password" name="password" label={t('currentPassword')}
            autoComplete="current-password" inputRef={passwordRef} />
        </Form>
      </div>
    </ModalDialog>
  );
}
