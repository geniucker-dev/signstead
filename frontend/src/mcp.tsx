import { useI18n } from './i18n/context';
import { Form, StatusBadge } from './shared';
import type { ClientType } from './applications';

export type McpConnection = {
  kind: 'website' | 'resource';
  client_type?: ClientType;
  id: string;
  client: string;
  resource?: string;
  uri?: string;
  scopes: string[];
  offline_until?: string | null;
  offline_status?: 'pending' | 'active' | 'ended' | null;
};

export function McpConnections({

  connections,
  disabled,
  disconnect,
}: {

  connections: McpConnection[];
  disabled: boolean;
  disconnect: (connection: McpConnection) => Promise<void>;
}) {
  const { formatDateTime, formatRich, t } = useI18n();

  if (connections.length === 0) return null;

  return (
    <section className="card">
      <div className="card-header">
        <div className="card-header-copy">
          <h2>{t('authorizedConnections')}</h2>
          <p className="card-description">
            {t('reviewOrDisconnectApplicationsYouHaveAuthorized')}
          </p>
        </div>
      </div>
      <ul className="item-list">
        {connections.map(connection => (
          <li className="item-row" key={connection.kind + connection.id}>
            <div className="item-row-main">
              <div className="item-row-title">
                <span>{connection.client}</span>
                {connection.offline_status === 'pending' && (
                  <StatusBadge tone="warning">
                    {t('offlineAccessPending')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'active' && (
                  <StatusBadge tone="info">
                    {t('offlineAccessActive')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'ended' && (
                  <StatusBadge tone="neutral">
                    {t('offlineAccessEnded')}
                  </StatusBadge>
                )}
              </div>
              <div className="item-row-meta">
                {connection.kind === 'website' ? <span>{t(connection.client_type === 'native_public' ? 'nativeApplication' : 'webClientBadge')}</span> : (
                  <><span>{connection.resource}</span><code>{connection.uri}</code></>
                )}
                <span>·</span>
                <span>{connection.scopes.join(' · ')}</span>
              </div>
              {connection.offline_status === 'pending' && (
                <p className="field-help">
                  {t('offlineAccessApprovedWaitingForTheClientToRedeemThe')}
                </p>
              )}
              {connection.offline_status === 'active' && connection.offline_until && (
                <p className="field-help">
                  {formatRich('offlineAccessUntil', {
                    date: <time dateTime={connection.offline_until}>{formatDateTime(connection.offline_until)}</time>,
                  })}
                </p>
              )}
              {connection.offline_status === 'ended' && (
                <p className="field-help">{t('offlineAccessHasEnded')}</p>
              )}
            </div>
            <Form
              variant="ghost-danger"
              size="sm"
              className="form-inline-action"
              disabled={disabled}
              submit={t('disconnect')}
              action={() => disconnect(connection)}
            />
          </li>
        ))}
      </ul>
    </section>
  );
}
