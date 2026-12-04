import { useCallback, type Dispatch, type SetStateAction } from 'react';
import { ReviewedDelivery } from './console_delivery';
import { useI18n } from './i18n/context';
import { api, ApiError, CopyValueField, ReauthCancelledError, shouldRefreshAfterWrite, type WithReauth } from './shared';
import type { DeliveryAttempt } from './delivery_state';
import type { Credential, Details, PendingDelivery, PrepareDelivery } from './project_admin_types';

export function useProjectAdminDelivery({
  email, sessionId, withReauth, beginDelivery, closeDelivery, setDelivery, load, isCurrentWorkspace,
}: {
  email?: string;
  sessionId?: string;
  withReauth: WithReauth;
  beginDelivery: () => DeliveryAttempt | undefined;
  closeDelivery: () => void;
  setDelivery: Dispatch<SetStateAction<PendingDelivery | undefined>>;
  load: (notice?: ApiError) => Promise<void>;
  isCurrentWorkspace: (session: string, project: string) => boolean;
}) {
  return useCallback<PrepareDelivery>(async (proj, target, action, body, groups) => {
    if (!sessionId || !email) throw new ApiError(401, 'authentication_required');
    const targetPath = '/api/project/admin' + action;
    const payload = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
    const session = { email, current_session_id: sessionId };
    let discarded = false;
    try {
      await withReauth(async ({ sessionId, isCurrent }) => {
        const attempt = beginDelivery();
        if (!attempt) throw new ApiError(409, 'security_session_changed');
        const pending = { project: proj, target, groups, session, attempt };
        setDelivery(pending);
        try {
          const cred = await api<Credential>(targetPath, payload, {
            deliverySession: sessionId, isCurrent: () => attempt.isCurrent() && isCurrent(),
          });
          if (!attempt.isCurrent()) throw new ReauthCancelledError();
          if (!isCurrent()) throw new ApiError(409, 'security_session_changed');
          setDelivery({ ...pending, credential: cred });
        } catch (err) {
          if (!attempt.isCurrent()) {
            discarded = true;
            throw new ReauthCancelledError();
          }
          closeDelivery();
          throw err;
        }
      }, { sessionId: session.current_session_id, isValid: () =>
        !discarded && isCurrentWorkspace(session.current_session_id, proj.id) });
      void load();
    } catch (err) {
      if (err instanceof ApiError && ['invite_status_changed', 'security_session_changed'].includes(err.message)) {
        void load(err);
      } else if (shouldRefreshAfterWrite(err)) {
        void load();
      }
      throw err;
    }
  }, [email, sessionId, withReauth, beginDelivery, closeDelivery, setDelivery, load, isCurrentWorkspace]);
}

export function ProjectAdminDeliveryModal({ details, delivery, loseDelivery }: {
  details: Details; delivery?: PendingDelivery; loseDelivery: (error: unknown) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const { project } = details;
  if (delivery?.session.current_session_id !== details.current_session_id ||
      project.state !== 'active' || project.id !== delivery.project.id) return null;
  const credential = delivery.credential;

  return (
    <ReviewedDelivery
      key={delivery.attempt.id}
      path="/api/project/admin/delivery-status"
      session={delivery.session}
      attempt={delivery.attempt}
      issued={Boolean(credential)}
      requiresActive
      title={credential && 'url' in credential && credential.recovery
        ? t('memberPasswordRecovery') : t('memberInvitation')}
      close={delivery.attempt.close}
      lose={loseDelivery}
    >
      {credential && (
        <>
          <div className="surface-inset">
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('project')}</span>
                <strong className="kv-value">{delivery.project.name}</strong>
              </div>
              <div className="kv-item">
                <span className="kv-label">{t('loginDomain')}</span>
                <span className="kv-value mono" style={{ fontSize: 'var(--text-sm)' }}>
                  {delivery.project.host}
                </span>
              </div>
              <div className="kv-item" style={{ gridColumn: '1 / -1' }}>
                <span className="kv-label">{t('recipient')}</span>
                <strong className="kv-value">{delivery.target}</strong>
              </div>
              {'url' in credential && credential.recovery && (
                <div className="kv-item">
                  <span className="kv-label">{t('recoveryMode')}</span>
                  <span className="kv-value">
                    {credential.revoke_passkeys
                      ? t('existingPasskeysAndSessionsWereRevokedImmediately')
                      : t('existingPasskeysWereKeptSessionsWillEndWhenThePassword')}
                  </span>
                </div>
              )}
              {delivery.groups && delivery.groups.length > 0 && (
                <div className="kv-item">
                  <span className="kv-label">{t('initialGroups')}</span>
                  <div className="tag-list">
                    {delivery.groups.map(g => (
                      <span className="tag" key={g}>
                        {g}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {'links' in credential ? (
            <div className="form-stack">
              <p className="field-help">
                {t('sendEachSingleUseLinkPrivatelyToItsIntendedRecipient')}
              </p>
              {credential.links.map(link => (
                <CopyValueField
                  key={link.email}
                  label={
                    credential.links.length === 1
                      ? t('invitationLink')
                      : `${t('invitationLinkFor')} ${link.email}`
                  }
                  value={link.url}
                  help={`${t('expires')} ${formatDateTime(link.expires_at)}`}
                />
              ))}
            </div>
          ) : (
            <CopyValueField
              label={
                credential.recovery
                  ? t('recoveryLink')
                  : t('invitationLink')
              }
              value={credential.url}
              help={
                credential.recovery
                  ? t('sendThisSingleUseLinkPrivatelyItExpiresIn30')
                  : t('sendThisSingleUseLinkPrivatelyItExpiresInSeven')
              }
            />
          )}
        </>
      )}
    </ReviewedDelivery>
  );
}
