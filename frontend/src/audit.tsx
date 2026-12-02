import { useI18n } from './i18n/context';
import { useEffect, useRef, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import {
  api,
  Callout,
  EmptyState,
  Form,

  SelectField,
  StatusBadge,
} from './shared';

type Event = {
  id: string;
  project_id: string | null;
  action: string;
  target: string | null;
  actor: string | null;
  actor_kind: 'instance' | 'project' | 'system' | 'legacy_console' | 'legacy_unknown';
  scope_change: { resource: string; kind: 'member' | 'group'; subject: string; scope: string } | null;
  at: string;
  result: 'succeeded' | 'denied' | null;
  correlation_id: string | null;
};

const actorKinds = {
  instance: 'instanceAdministrator',
  project: 'auditProjectActor',
  system: 'auditSystemActor',
  legacy_console: 'auditFormerConsoleActor',
  legacy_unknown: 'auditUnknownActor',
} as const;

type Result = { events: Event[]; next: string | null };
type View = Result & { filters: Record<string, string>; revision: number };

function query(fields: Record<string, string>) {
  return new URLSearchParams(Object.entries(fields).filter(([, value]) => value));
}

export function AuditPanel({ path }: { path: string }) {
  const { formatDateTime, formatError, formatPlural, t } = useI18n();

  const [view, setView] = useState<View>();
  const [filtering, setFiltering] = useState(false);
  const [error, setError] = useState<unknown>();
  const revision = useRef(0);
  const pendingFilter = useRef(false);

  async function applyFilters(filters: View['filters']) {
    const id = ++revision.current;
    const isCurrent = () => revision.current === id;
    pendingFilter.current = true;
    setFiltering(true);
    try {
      const result = await api<Result>(path + '?' + query(filters), undefined, { isCurrent });
      if (revision.current === id) {
        setView({ ...result, filters, revision: id });
        setError(undefined);
      }
    } catch (err) {
      if (revision.current === id) throw err;
    } finally {
      if (revision.current === id) {
        pendingFilter.current = false;
        setFiltering(false);
      }
    }
  }

  useEffect(() => {
    setView(undefined);
    setError(undefined);
    const id = revision.current + 1;
    void applyFilters({}).catch(err => {
      if (revision.current === id) setError(err);
    });
    return () => {
      revision.current++;
    };
  }, [path]);

  async function loadOlder() {
    if (!view?.next || pendingFilter.current) return;
    const id = revision.current;
    try {
      const result = await api<Result>(path + '?' + query({ ...view.filters, before: view.next }));
      if (revision.current === id) {
        setView(current =>
          current === view
            ? { ...view, events: [...view.events, ...result.events], next: result.next }
            : current,
        );
      }
    } catch (err) {
      if (revision.current === id) throw err;
    }
  }

  async function download() {
    if (!view || pendingFilter.current) return;
    const id = revision.current;
    const result = await api<{ events: unknown[] }>(path + '/export?' + query(view.filters));
    if (revision.current !== id) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }),
    );
    const link = document.createElement('a');
    link.href = url;
    link.download = 'signstead-audit.json';
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="form-stack" style={{ gap: 'var(--space-6)' }}>
      <section className="card">
        <div className="card-body">
          <Form
            className="filter-bar"
            submit={t('filterEvents')}
            fullWidth
            action={async fields => {
              const normalized = Object.fromEntries(
                Object.entries(fields).map(([key, value]) => [key, value.trim()]),
              );
              await applyFilters(normalized);
            }}
          >
            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-action">
                {t('actionPrefix')}
              </Label.Root>
              <input
                id="audit-action"
                name="action"
                className="input mono"
                maxLength={100}
                placeholder="domain."
              />
            </div>

            <SelectField id="audit-result" name="result" label={t('result')} defaultValue="">
              <option value="">{t('allResults')}</option>
              <option value="succeeded">{t('succeeded')}</option>
              <option value="denied">{t('denied')}</option>
              <option value="unknown">{t('unknown')}</option>
            </SelectField>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-from">
                {t('fromDateUTC')}
              </Label.Root>
              <input id="audit-from" name="from" className="input" type="date" />
            </div>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-through">
                {t('throughDateUTC')}
              </Label.Root>
              <input id="audit-through" name="through" className="input" type="date" />
            </div>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-correlation">
                {t('correlationID')}
              </Label.Root>
              <input
                id="audit-correlation"
                name="correlation"
                className="input mono"
                maxLength={36}
                placeholder="UUID"
              />
            </div>
          </Form>
        </div>
      </section>

      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {formatError(error)}
        </Callout>
      )}

      {!view && !error && (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">{t('loadingEvents')}</div>
        </div>
      )}

      {view && (
        <section className="card">
          <div className="card-header">
            <div className="card-header-copy">
              <h2>{t('events')}</h2>
              <p className="card-description">
                {formatPlural(view.events.length, { one: 'auditEventCountOne', other: 'auditEventCountOther' })}
              </p>
            </div>
            <Form
              key={'export-' + view.revision}
              variant="secondary"
              size="sm"
              className="form-inline-action"
              disabled={filtering}
              submit={t('exportRedactedJSON')}
              action={download}
            />
          </div>

          {!view.events.length ? (
            <EmptyState
              icon="audit"
              title={t('noEventsMatchTheseFilters')}
              description={t('adjustTheActionPrefixOutcomeUTCDateRangeOrCorrelation')}
            />
          ) : (
            <ul className="item-list">
              {view.events.map(event => (
                <li className="item-row" key={event.id} style={{ alignItems: 'flex-start' }}>
                  <div className="item-row-main">
                    <div className="item-row-title">
                      <code>{event.action}</code>
                      {event.result === 'succeeded' ? (
                        <StatusBadge tone="success">{t('succeeded')}</StatusBadge>
                      ) : event.result === 'denied' ? (
                        <StatusBadge tone="danger">{t('denied')}</StatusBadge>
                      ) : (
                        <StatusBadge tone="neutral">{t('unknownResult')}</StatusBadge>
                      )}
                      <time
                        dateTime={event.at}
                        style={{ fontSize: 'var(--text-sm)', fontWeight: 500, color: 'var(--ink-muted)' }}
                      >
                        {formatDateTime(event.at)}
                      </time>
                    </div>
                    <div className="item-row-meta">
                      <span>
                        {t('actor')}: {event.actor ?? t(actorKinds[event.actor_kind])}
                      </span>
                      {event.actor && <span className="tag">{t(actorKinds[event.actor_kind])}</span>}
                      {event.target && !event.scope_change && (
                        <span>
                          {t('target')}: <code>{event.target}</code>
                        </span>
                      )}
                      {event.scope_change && (
                        <>
                          <span>
                            {t('resourceID')}: <code>{event.scope_change.resource}</code>
                          </span>
                          <span>
                            {event.scope_change.kind === 'member'
                              ? t('memberID')
                              : t('groupID')}
                            : <code>{event.scope_change.subject}</code>
                          </span>
                          <span>
                            {t('scope2')}: <code>{event.scope_change.scope}</code>
                          </span>
                        </>
                      )}
                      {event.project_id && (
                        <span>
                          {t('projectID')}: <code>{event.project_id}</code>
                        </span>
                      )}
                      {event.correlation_id && (
                        <span>
                          {t('correlationID')}: <code>{event.correlation_id}</code>
                        </span>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {view.next && (
            <div className="card-footer">
              <span className="field-help">
                {t('moreEventsAreAvailable')}
              </span>
              <Form
                key={'older-' + view.revision}
                variant="secondary"
                size="sm"
                className="form-inline-action"
                disabled={filtering}
                submit={t('loadOlderEvents')}
                action={loadOlder}
              />
            </div>
          )}
        </section>
      )}
    </div>
  );
}
