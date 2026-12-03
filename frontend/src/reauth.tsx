import { useRef } from 'react';
import { ModalDialog } from './dialog';
import { useI18n } from './i18n/context';
import { ConfirmPasskey, hasPasskeySupport } from './passkeys';
import { api, Form, PasswordField } from './shared';

export type ReauthBase = '/api/console' | '/api/project';

export function StepUpReauthDialog({ open, base, sessionId, canSubmit, onDone, onCancel }: {
  open: boolean;
  base: ReauthBase;
  sessionId?: string;
  canSubmit?: () => boolean;
  onDone: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const passwordRef = useRef<HTMLInputElement>(null);
  return (
    <ModalDialog open={open} elevated narrow initialFocusRef={passwordRef} onClose={onCancel}
      title={t('confirmYourIdentity')} description={t('stepUpModalDescription')}
      footer={<button type="button" className="btn btn-secondary" onClick={onCancel}>{t('cancel')}</button>}>
      <div className="form-stack">
        <Form fullWidth submit={t('confirmPassword')} action={async fields => {
          await api(base + '/reauthenticate', { password: fields.password, current_session_id: sessionId },
            { ...(canSubmit ? { isCurrent: canSubmit } : {}), expectedStatus: 204 });
          if (canSubmit && !canSubmit()) return;
          onDone();
        }}>
          <PasswordField id="step-up-password" name="password" label={t('currentPassword')}
            autoComplete="current-password" inputRef={passwordRef} />
        </Form>
        {hasPasskeySupport() && <>
          <div className="or-divider"><span>{t('orConfirmWithPasskey')}</span></div>
          <ConfirmPasskey base={base} sessionId={sessionId} canSubmit={canSubmit} fullWidth done={onDone} />
        </>}
      </div>
    </ModalDialog>
  );
}
