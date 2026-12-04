import { useState } from 'react';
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

const VISIBLE_CONNECTIONS_LIMIT = 3;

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

  const [showAll, setShowAll] = useState(false);
  const hiddenCount = connections.length - VISIBLE_CONNECTIONS_LIMIT;
  const visible = showAll ? connections : connections.slice(0, VISIBLE_CONNECTIONS_LIMIT);

  if (connections.length === 0) return null;

  return (
    <section className="card">
      <div className="card-header">
        <div className="card-header-copy">
          <div className="item-row-title">
            <h2>{t('authorizedConnections')}</h2>
            <span className="tab-count">{connections.length}</span>
          </div>
          <p className="card-description">
            {t('reviewOrDisconnectApplicationsYouHaveAuthorized')}
          </p>
        </div>
      </div>
      <ul className="item-list">
        {visible.map(connection => (
          <li className="item-row item-row-compact" key={connection.kind + connection.id}>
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
                  <><span>{connection.resource}</span><code className="pat-resource-uri-compact" title={connection.uri}>{connection.uri}</code></>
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
      {hiddenCount > 0 && <div className="connections-overflow-bar">
        <button type="button" className="btn btn-ghost btn-sm" aria-expanded={showAll} onClick={() => setShowAll(all => !all)}>
          {showAll ? t('showFewerConnections')
            : t(hiddenCount === 1 ? 'showMoreConnectionsOne' : 'showMoreConnectionsOther', { count: hiddenCount })}
        </button>
      </div>}
    </section>
  );
}
