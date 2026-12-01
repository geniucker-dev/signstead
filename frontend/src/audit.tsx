import { useEffect, useRef, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import {
  api,
  Callout,
  EmptyState,
  Form,
  message,
  SelectField,
  StatusBadge,
} from './shared';

type Event = {
  id: string;
  project_id: string | null;
  action: string;
  target: string | null;
  actor: string | null;
  scope_change: { resource: string; kind: 'member' | 'group'; subject: string; scope: string } | null;
  at: string;
  result: 'succeeded' | 'denied' | null;
  correlation_id: string | null;
};

type Result = { events: Event[]; next: string | null };
type View = Result & { filters: Record<string, string>; revision: number };

function query(fields: Record<string, string>) {
  return new URLSearchParams(Object.entries(fields).filter(([, value]) => value));
}

export function AuditPanel({ path, zh }: { path: string; zh: boolean }) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const [view, setView] = useState<View>();
  const [filtering, setFiltering] = useState(false);
  const [error, setError] = useState<unknown>();
  const revision = useRef(0);
  const pendingFilter = useRef(false);

  async function applyFilters(filters: View['filters']) {
    const id = ++revision.current;
    pendingFilter.current = true;
    setFiltering(true);
    try {
      const result = await api<Result>(path + '?' + query(filters));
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
            zh={zh}
            className="filter-bar"
            submit={t('Filter events', '筛选事件')}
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
                {t('Action prefix', '动作前缀')}
              </Label.Root>
              <input
                id="audit-action"
                name="action"
                className="input mono"
                maxLength={100}
                placeholder="domain."
              />
            </div>

            <SelectField id="audit-result" name="result" label={t('Result', '结果')} defaultValue="">
              <option value="">{t('All results', '全部结果')}</option>
              <option value="succeeded">{t('Succeeded', '成功')}</option>
              <option value="denied">{t('Denied', '已拒绝')}</option>
              <option value="unknown">{t('Unknown', '未知')}</option>
            </SelectField>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-from">
                {t('From date (UTC)', '起始日期（UTC）')}
              </Label.Root>
              <input id="audit-from" name="from" className="input" type="date" />
            </div>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-through">
                {t('Through date (UTC)', '截止日期（UTC）')}
              </Label.Root>
              <input id="audit-through" name="through" className="input" type="date" />
            </div>

            <div className="field field-full">
              <Label.Root className="field-label" htmlFor="audit-correlation">
                {t('Correlation ID', '关联 ID')}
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
          {message(error, zh)}
        </Callout>
      )}

      {!view && !error && (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">{t('Loading events…', '正在加载事件…')}</div>
        </div>
      )}

      {view && (
        <section className="card">
          <div className="card-header">
            <div className="card-header-copy">
              <h2>{t('Events', '事件记录')}</h2>
              <p className="card-description">
                {t(
                  `Showing ${view.events.length} event${view.events.length === 1 ? '' : 's'} (max export 10,000)`,
                  `已显示 ${view.events.length} 条事件（单次最多导出 10,000 条）`,
                )}
              </p>
            </div>
            <Form
              key={'export-' + view.revision}
              zh={zh}
              variant="secondary"
              size="sm"
              className="form-inline-action"
              disabled={filtering}
              submit={t('Export redacted JSON', '导出脱敏事件')}
              action={download}
            />
          </div>

          {!view.events.length ? (
            <EmptyState
              icon="audit"
              title={t('No events match these filters', '没有符合条件的事件')}
              description={t(
                'Adjust the action prefix, outcome, UTC date range, or correlation ID above.',
                '可调整上方的动作前缀、结果、UTC 日期范围或关联 ID 后重新筛选。',
              )}
            />
          ) : (
            <ul className="item-list">
              {view.events.map(event => (
                <li className="item-row" key={event.id} style={{ alignItems: 'flex-start' }}>
                  <div className="item-row-main">
                    <div className="item-row-title">
                      <code>{event.action}</code>
                      {event.result === 'succeeded' ? (
                        <StatusBadge tone="success">{t('Succeeded', '成功')}</StatusBadge>
                      ) : event.result === 'denied' ? (
                        <StatusBadge tone="danger">{t('Denied', '已拒绝')}</StatusBadge>
                      ) : (
                        <StatusBadge tone="neutral">{t('Unknown result', '结果未知')}</StatusBadge>
                      )}
                      <time
                        dateTime={event.at}
                        style={{ fontSize: 'var(--text-xs)', fontWeight: 500, color: 'var(--ink-muted)' }}
                      >
                        {new Date(event.at).toLocaleString(zh ? 'zh-CN' : 'en')}
                      </time>
                    </div>
                    <div className="item-row-meta">
                      {event.actor && (
                        <span>
                          {t('Actor', '操作者')}: {event.actor}
                        </span>
                      )}
                      {event.target && !event.scope_change && (
                        <span>
                          {t('Target', '对象')}: <code>{event.target}</code>
                        </span>
                      )}
                      {event.scope_change && (
                        <>
                          <span>
                            {t('Resource ID', '资源 ID')}: <code>{event.scope_change.resource}</code>
                          </span>
                          <span>
                            {event.scope_change.kind === 'member'
                              ? t('Member ID', '成员 ID')
                              : t('Group ID', '群组 ID')}
                            : <code>{event.scope_change.subject}</code>
                          </span>
                          <span>
                            {t('Scope', '权限范围')}: <code>{event.scope_change.scope}</code>
                          </span>
                        </>
                      )}
                      {event.project_id && (
                        <span>
                          {t('Project ID', '项目 ID')}: <code>{event.project_id}</code>
                        </span>
                      )}
                      {event.correlation_id && (
                        <span>
                          {t('Correlation ID', '关联 ID')}: <code>{event.correlation_id}</code>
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
                {t('More events are available.', '还有更早的事件记录。')}
              </span>
              <Form
                key={'older-' + view.revision}
                zh={zh}
                variant="secondary"
                size="sm"
                className="form-inline-action"
                disabled={filtering}
                submit={t('Load older events', '加载更早事件')}
                action={loadOlder}
              />
            </div>
          )}
        </section>
      )}
    </div>
  );
}
