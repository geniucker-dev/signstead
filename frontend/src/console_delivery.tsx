import { useEffect, useRef, useState, type ReactNode } from 'react';
import { api, ApiError, Callout, Delivery, Icon } from './shared';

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
  zh,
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
  zh: boolean;
  close: () => void;
  lose: (error: unknown) => void;
}) {
  const [phase, setPhase] = useState<'checking' | 'ready' | 'unavailable'>('checking');
  const [retry, setRetry] = useState(0);
  const away = useRef(!windowIsFocused());
  const t = (en: string, cn: string) => (zh ? cn : en);

  useEffect(() => {
    let generation = 0;
    let busy = false;
    let unavailable = false;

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
      invalidate();
      if (!unavailable) setPhase('checking');
    };
    const checkForeground = () => {
      if (!windowIsFocused()) {
        background();
        return;
      }
      away.current = false;
      void check(true);
    };
    const timer = issued ? window.setInterval(() => void check(), 2000) : undefined;
    window.addEventListener('focus', checkForeground);
    window.addEventListener('blur', background);
    document.addEventListener('visibilitychange', checkForeground);
    if (!windowIsFocused()) background();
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
        title={t('Issuing credential…', '正在签发凭据…')}
        close={close}
        closeLabel={t('Discard delivery', '放弃交付')}
      >
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            {t(
              'Waiting for the issuance response… Keep this window focused.',
              '正在等待签发结果… 请保持当前窗口处于焦点状态。',
            )}
          </div>
        </div>
      </Delivery>
    );
  }

  const ready = phase === 'ready' && !away.current && windowIsFocused() && attempt.isCurrent();

  return (
    <Delivery
      title={ready ? title : t('Issued, awaiting verification', '已签发，等待核对')}
      description={
        ready
          ? t(
              'Shown once. Copy and deliver privately before closing.',
              '仅显示一次。关闭前请复制并私下发送。',
            )
          : t(
              'Verifying active focus and current administrator session before revealing secrets.',
              '显示凭据前正在核对窗口焦点与当前管理员会话。',
            )
      }
      close={close}
      closeLabel={ready ? t('Done', '完成') : t('Discard delivery', '放弃交付')}
      primaryClose={ready}
    >
      {ready ? (
        <>
          <Callout
            tone="warning"
            title={t('Copy now — shown once only', '请立即复制 — 仅显示一次')}
          >
            {t(
              'Signstead does not send email or store plaintext credentials after you close this window.',
              '关闭此窗口后无法再次查看明文密钥或链接；Signstead 不会自动发送邮件。',
            )}
          </Callout>
          {children}
        </>
      ) : phase !== 'unavailable' ? (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            <strong className="callout-title">
              {t('Checking your current access…', '正在核对当前权限…')}
            </strong>
            <div>
              {t(
                'Secrets stay hidden whenever this tab loses focus or switches session.',
                '标签页失焦或会话切换时将自动隐藏凭据。',
              )}
            </div>
          </div>
        </div>
      ) : (
        <>
          <Callout
            tone="warning"
            role="status"
            title={t('Access could not be verified', '暂时无法核对当前权限')}
          >
            {t(
              'The credential was issued. Your access could not be checked.',
              '凭据已签发，暂时无法核对当前权限。',
            )}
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
              {t('Retry access check', '重试权限核对')}
            </button>
          </div>
        </>
      )}
    </Delivery>
  );
}
