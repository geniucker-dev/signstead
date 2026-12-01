import { useI18n } from './i18n/context';
import { ConfirmPasskey, hasPasskeySupport } from './passkeys';
import { api, Callout, Form, PasswordField } from './shared';

export type ReauthBase = '/api/console' | '/api/project';

export function StepUpReauthCard({ base, inlineInModal = false, sessionId, onDone, onDismiss }: {
  base: ReauthBase;
  inlineInModal?: boolean;
  sessionId?: string;
  onDone: () => void;
  onDismiss?: () => void;
}) {
  const { t } = useI18n();
  function done() {
    window.dispatchEvent(new Event('signstead-reauthenticated'));
    onDone();
  }

  return (
    <section className={inlineInModal ? 'surface-inset' : 'card'}>
      {!inlineInModal && (
        <div className="card-header">
          <div className="card-header-copy">
            <h2>{t('confirmYourIdentity')}</h2>
            <p className="card-description">{t('thisSensitiveActionRequiresARecentLoginConfirmWithYour')}</p>
          </div>
          {onDismiss && <button type="button" className="btn btn-ghost btn-sm" onClick={onDismiss}>{t('dismiss')}</button>}
        </div>
      )}
      <div className={inlineInModal ? 'form-stack' : 'card-body'}>
        {inlineInModal && (
          <div>
            <strong>{t('confirmYourIdentity')}</strong>
            <p className="field-help">{t('confirmYourPasswordOrPasskeyBelowThenSubmitAgain')}</p>
          </div>
        )}
        <Form submit={t('confirmPassword')} action={async fields => {
          await api(base + '/reauthenticate', { password: fields.password, current_session_id: sessionId });
          done();
        }}>
          <PasswordField name="password" label={t('currentPassword')} autoComplete="current-password" />
        </Form>
        {hasPasskeySupport() && <ConfirmPasskey base={base} sessionId={sessionId} done={done} />}
      </div>
    </section>
  );
}

export function ReauthenticatedNotice() {
  const { t } = useI18n();
  return <Callout tone="success" role="status">{t('identityConfirmedRetryTheChange')}</Callout>;
}
