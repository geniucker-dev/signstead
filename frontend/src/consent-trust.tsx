import { useI18n } from './i18n/context';
import { Icon, initialsFromDisplayName } from './shared';

export function Monogram({ name }: { name: string }) {
  return <span className="app-tile-icon" aria-hidden="true">{initialsFromDisplayName(name) || 'A'}</span>;
}

export function ConsentTrust({ client, target, targetLabel, uri, callback, email }: {
  client: string;
  target: string;
  targetLabel: string;
  uri?: string;
  callback: string;
  email?: string;
}) {
  const { t } = useI18n();
  return (
    <div className="consent-trust">
      <div className="trust-route">
        <div className="trust-party">
          <Monogram name={client} />
          <div><small>{t('requestingClient')}</small><strong>{client}</strong></div>
        </div>
        <Icon name="chevron-right" />
        <div className="trust-party">
          <Monogram name={target} />
          <div><small>{targetLabel}</small><strong>{target}</strong></div>
        </div>
      </div>
      <dl className="trust-details">
        {uri && <div><dt>{t('resourceURI')}</dt><dd className="mono">{uri}</dd></div>}
        <div><dt>{t('callbackURL')}</dt><dd className="mono">{callback}</dd></div>
        {email && <div><dt>{t('signedInAccount')}</dt><dd>{email}</dd></div>}
      </dl>
    </div>
  );
}
