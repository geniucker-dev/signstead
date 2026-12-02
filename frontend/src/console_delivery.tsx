import { Delivery } from './dialog';
import { useI18n } from './i18n/context';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { api, ApiError, Callout, Icon } from './shared';

export type DeliverySession = { email: string; current_session_id: string };
export type DeliveryAttempt = { id: number; isCurrent: () => boolean; close: () => void };

function windowIsFocused() {
  return !document.hidden && document.hasFocus();
}

export function ReviewedDelivery({
  path,
  session,
  attempt,
  issued,
  requiresActive = false,
  title,
  children,

  close,
  lose,
}: {
  path: string;
  session: DeliverySession;
  attempt: DeliveryAttempt;
  issued: boolean;
  requiresActive?: boolean;
  title: string;
  children: ReactNode;

  close: () => void;
  lose: (error: unknown) => void;
}) {
  const { t } = useI18n();
  const [phase, setPhase] = useState<'checking' | 'ready' | 'unavailable'>('checking');
  const [retry, setRetry] = useState(0);
  const away = useRef(!windowIsFocused());


  useEffect(() => {
    let generation = 0;
    let busy = false;
    let unavailable = false;
    let waking = false;

    const invalidate = () => {
      generation++;
      busy = false;
    };

    async function check(foreground = false) {
      if (!issued || !attempt.isCurrent()) return;
      if (foreground) {
        invalidate();
        if (!unavailable) setPhase('checking');
      } else if (busy) return;
      busy = true;
      const request = ++generation;
      const isCurrent = () => request === generation && attempt.isCurrent();
      try {
        const current = await api<DeliverySession & { state: string | null }>(path, undefined, { isCurrent });
        if (!isCurrent()) return;
        if (current.email !== session.email || current.current_session_id !== session.current_session_id) {
          lose(new ApiError(409, 'security_session_changed'));
        } else if (requiresActive && current.state !== 'active') {
          lose(new ApiError(409, 'delivery_project_inactive'));
        } else if (!away.current && windowIsFocused() && !unavailable) {
          setPhase('ready');
        }
      } catch (error) {
        if (!isCurrent()) return;
        if (error instanceof ApiError && error.status < 500) lose(error);
        else {
          unavailable = true;
          setPhase('unavailable');
        }
      } finally {
        if (isCurrent()) busy = false;
      }
    }

    const background = () => {
      away.current = true;
      waking = false;
      invalidate();
      if (!unavailable) setPhase('checking');
    };
    const checkForeground = () => {
      if (!windowIsFocused()) {
        background();
        return;
      }
      away.current = false;
      if (waking) return;
      waking = true;
      queueMicrotask(() => { waking = false; });
      void check(true);
    };
    const timer = issued ? window.setInterval(() => {
      if (away.current || document.hidden) return;
      void check();
    }, 2000) : undefined;
    window.addEventListener('focus', checkForeground);
    window.addEventListener('blur', background);
    document.addEventListener('visibilitychange', checkForeground);
    if (!windowIsFocused()) background();
    else away.current = false;
    void check();
    return () => {
      invalidate();
      window.removeEventListener('focus', checkForeground);
      window.removeEventListener('blur', background);
      document.removeEventListener('visibilitychange', checkForeground);
      window.clearInterval(timer);
    };
  }, [path, session.email, session.current_session_id, attempt, issued, requiresActive, retry]);

  if (!issued) {
    return (
      <Delivery
        title={t('issuingCredential')}
        close={close}
        closeLabel={t('discardDelivery')}
      >
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            {t('waitingForTheIssuanceResponseKeepThisWindowFocused')}
          </div>
        </div>
      </Delivery>
    );
  }

  const ready = phase === 'ready' && !away.current && windowIsFocused() && attempt.isCurrent();

  return (
    <Delivery
      title={ready ? title : t('issuedAwaitingVerification')}
      description={
        ready
          ? t('shownOnceCopyAndDeliverPrivatelyBeforeClosing')
          : t('verifyingActiveFocusAndCurrentAdministratorSessionBeforeRevealingSecrets')
      }
      close={close}
      closeLabel={ready ? t('done') : t('discardDelivery')}
      primaryClose={ready}
    >
      {ready ? (
        <>
          <Callout
            tone="warning"
            title={t('copyNowShownOnceOnly')}
          >
            {t('signsteadDoesNotSendEmailOrStorePlaintextCredentialsAfter')}
          </Callout>
          {children}
        </>
      ) : phase !== 'unavailable' ? (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            <strong className="callout-title">
              {t('checkingYourCurrentAccess')}
            </strong>
            <div>
              {t('secretsStayHiddenWheneverThisTabLosesFocusOrSwitches')}
            </div>
          </div>
        </div>
      ) : (
        <>
          <Callout
            tone="warning"
            role="status"
            title={t('accessCouldNotBeVerified')}
          >
            {t('theCredentialWasIssuedYourAccessCouldNotBeChecked')}
          </Callout>
          <div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setPhase('checking');
                setRetry(value => value + 1);
              }}
            >
              <Icon name="refresh" size={16} />
              {t('retryAccessCheck')}
            </button>
          </div>
        </>
      )}
    </Delivery>
  );
}
