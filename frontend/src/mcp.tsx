import { useState, type ReactNode } from 'react';
import * as Label from '@radix-ui/react-label';
import { SecretRotation, type SecretChange, type SecretState } from './secret_rotation';
import {
  api,
  ApiError,
  Callout,
  EmptyState,
  Field,
  Form,
  Icon,
  message,
  ModalDialog,
  PasswordField,
  SelectField,
  StatusBadge,
  Topbar,
  useLanguage,
} from './shared';
import { hasPasskeySupport, PasskeyLogin } from './passkeys';
import { usePendingAuthorization } from './pending-authorization';

const projectApi = '/api/project';
type Scope = { scope: string; description: string };
type Resource = SecretState & { uri: string; enabled: boolean; scopes: Scope[] };
type Client = SecretState & {
  resource_id: string;
  enabled: boolean;
  allow_offline: boolean;
  token_endpoint_auth_method: string;
  redirect_uri: string;
  scopes: string[];
};
type Source = { resource_id: string; scope: string; kind: 'member' | 'group'; subject: string };
type ManagedConnection = {
  id: string;
  resource_id: string;
  member: string;
  client: string;
  scopes: string[];
  offline_until: string | null;
};
export type McpConfiguration = {
  resources: Resource[];
  clients: Client[];
  sources: Source[];
  connections: ManagedConnection[];
};
export type McpRegistration = '/mcp/resources' | '/mcp/clients';

function parseDefinitions(text: string) {
  return text
    .trim()
    .split('\n')
    .map(line => {
      const [scope, ...description] = line.trim().split(/\s+/);
      return { scope, description: description.join(' ') };
    });
}

export function McpAdmin({
  configuration,
  members,
  groups,
  active,
  zh,
  projectName,
  modalReauth,
  onModalOpenChange,
  register,
  change,
  changeSecret,
}: {
  configuration: McpConfiguration;
  members: { id: string; email: string; disabled: boolean }[];
  groups: { id: string; name: string }[];
  active: boolean;
  zh: boolean;
  projectName?: string;
  modalReauth?: ReactNode;
  onModalOpenChange?: (open: boolean) => void;
  register: (name: string, endpoint: McpRegistration, body: unknown) => Promise<void>;
  change: (endpoint: string, body: unknown) => Promise<void>;
  changeSecret: (name: string, body: SecretChange) => Promise<void>;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const [clientFormVersions, setClientFormVersions] = useState<Record<string, number>>({});
  const [registerModalOpen, setRegisterModalOpenState] = useState(false);
  const setRegisterModalOpen = (next: boolean) => {
    setRegisterModalOpenState(next);
    onModalOpenChange?.(next);
  };
  const [resourceFormVersion, setResourceFormVersion] = useState(0);

  return (
    <div className="form-stack" style={{ gap: 'var(--space-6)' }}>
      <div className="page-header">
        <div className="page-header-copy">
          <span className="page-eyebrow">
            {t('Optional integration', '可选集成')}
            {projectName ? ` · ${projectName}` : ''}
          </span>
          <h1>{t('MCP authorization', 'MCP 授权')}</h1>
          <p className="page-subtitle">
            {t(
              'Optional OAuth authorization for third-party Model Context Protocol (MCP) resources and tool clients. Not required for standard website sign-in.',
              '面向第三方 MCP 工具服务的可选 OAuth 授权管理；普通网站登录无需配置此项。',
            )}
          </p>
        </div>
        {active && (
          <div className="page-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setRegisterModalOpen(true)}
            >
              <Icon name="plus" size={16} />
              {t('Register MCP resource', '登记 MCP 资源')}
            </button>
          </div>
        )}
      </div>

      {!active && (
        <Callout tone="warning">
          {t(
            'MCP is unavailable for this project. Saved permissions are shown below.',
            '此项目当前无法使用 MCP。下方仍显示已保存的权限配置。',
          )}
        </Callout>
      )}

      {!configuration.resources.length ? (
        <section className="card">
          <EmptyState
            icon="plug"
            title={t('No MCP resources registered', '尚未登记 MCP 资源')}
            description={t(
              'Register an MCP resource URI and its scopes only if you want members to authorize external MCP clients.',
              '仅在需要让成员授权外部 MCP 工具客户端访问受保护资源时再进行登记。',
            )}
            action={
              active ? (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => setRegisterModalOpen(true)}
                >
                  <Icon name="plus" size={16} />
                  {t('Register MCP resource', '登记 MCP 资源')}
                </button>
              ) : undefined
            }
          />
        </section>
      ) : (
        configuration.resources.map(resource => {
          const sources = configuration.sources.filter(source => source.resource_id === resource.id);
          const clients = configuration.clients.filter(client => client.resource_id === resource.id);
          const connections = configuration.connections.filter(
            connection => connection.resource_id === resource.id,
          );
          const toggle = (kind: 'resource' | 'client', object: { id: string; enabled: boolean }) =>
            change('/mcp/status', { kind, id: object.id, enabled: !object.enabled });

          return (
            <section className="card" aria-label={resource.name} key={resource.id}>
              <div className="card-header">
                <div className="card-header-copy">
                  <div className="item-row-title">
                    <h2>{resource.name}</h2>
                    {resource.enabled ? (
                      <StatusBadge tone="success">{t('Enabled', '已启用')}</StatusBadge>
                    ) : (
                      <StatusBadge tone="danger">{t('Disabled', '已停用')}</StatusBadge>
                    )}
                  </div>
                  <p className="card-description mono">
                    {resource.uri} · {t('Resource ID', '资源 ID')}: {resource.id}
                  </p>
                </div>
                {active && !resource.enabled && (
                  <Form
                    zh={zh}
                    variant="secondary"
                    size="sm"
                    className="form-inline-action"
                    submit={t('Enable resource', '启用资源')}
                    action={() => toggle('resource', resource)}
                  />
                )}
              </div>

              <div className="card-body">
                {/* Defined Scopes */}
                <div>
                  <h3 style={{ fontSize: '0.875rem', color: 'var(--ink-muted)', marginBottom: '0.5rem' }}>
                    {t('Defined scopes', '已定义权限范围')}
                  </h3>
                  <ul className="scope-list">
                    {resource.scopes.map(scope => (
                      <li className="scope-item" key={scope.scope}>
                        <span>{scope.description}</span>
                        <code>{scope.scope}</code>
                      </li>
                    ))}
                  </ul>
                </div>

                {/* Secret Rotation */}
                <SecretRotation
                  object={resource}
                  kind="mcp-resource"
                  active={active}
                  zh={zh}
                  change={changeSecret}
                />

                {/* 2-Column Permission Sources + Active Member Connections */}
                <div className="form-grid-2">
                  <div className="surface-inset">
                    <h3 style={{ fontSize: '0.9rem' }}>{t('Permission sources', '权限来源')}</h3>
                    {!sources.length ? (
                      <p className="field-help">{t('No permissions assigned.', '尚未分配权限。')}</p>
                    ) : (
                      <ul className="item-list item-list-bordered">
                        {sources.map(source => {
                          const member =
                            source.kind === 'member'
                              ? members.find(user => user.id === source.subject)
                              : undefined;
                          const name =
                            source.kind === 'member'
                              ? member?.email
                              : groups.find(group => group.id === source.subject)?.name;
                          return (
                            <li
                              className="item-row item-row-compact"
                              key={source.kind + source.subject + source.scope}
                            >
                              <div className="item-row-main">
                                <div className="item-row-title" style={{ fontSize: 'var(--text-sm)' }}>
                                  <span>
                                    {source.kind === 'member' ? t('Member', '成员') : t('Group', '组')}{' '}
                                    {name}
                                  </span>
                                  <code>{source.scope}</code>
                                </div>
                                {member?.disabled && (
                                  <span className="tag tag-danger">
                                    {t('Unavailable: member disabled', '不可用：成员已禁用')}
                                  </span>
                                )}
                              </div>
                              {active && (
                                <Form
                                  zh={zh}
                                  variant="ghost"
                                  size="sm"
                                  className="form-inline-action"
                                  submit={t('Remove resource permission', '撤销资源权限')}
                                  action={() =>
                                    change('/mcp/access', {
                                      ...source,
                                      resource: resource.id,
                                      allow: false,
                                    })
                                  }
                                />
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    )}

                    {active && (members.length > 0 || groups.length > 0) && (
                      <Form
                        zh={zh}
                        variant="secondary"
                        size="sm"
                        submit={t('Assign resource permission', '分配资源权限')}
                        action={fields => {
                          const [kind, subject] = fields.subject.split(':');
                          return change('/mcp/access', {
                            resource: resource.id,
                            scope: fields.scope,
                            kind,
                            subject,
                            allow: true,
                          });
                        }}
                      >
                        <SelectField
                          name="subject"
                          label={t('Member or group', '成员或组')}
                          required
                          compact
                          defaultValue=""
                        >
                          <option value="" disabled>
                            {t('Choose a member or group', '请选择成员或组')}
                          </option>
                          {members.map(user => (
                            <option key={user.id} value={'member:' + user.id}>
                              {user.email}
                            </option>
                          ))}
                          {groups.map(group => (
                            <option key={group.id} value={'group:' + group.id}>
                              {t('Group', '组')} {group.name}
                            </option>
                          ))}
                        </SelectField>
                        <SelectField
                          name="scope"
                          label={t('Permission scope', '权限范围')}
                          required
                          compact
                          defaultValue=""
                        >
                          <option value="" disabled>
                            {t('Choose a scope', '请选择权限范围')}
                          </option>
                          {resource.scopes.map(scope => (
                            <option key={scope.scope} value={scope.scope}>
                              {scope.scope}
                            </option>
                          ))}
                        </SelectField>
                      </Form>
                    )}
                  </div>

                  <div className="surface-inset">
                    <h3 style={{ fontSize: '0.9rem' }}>{t('Member connections', '成员连接')}</h3>
                    {!connections.length ? (
                      <p className="field-help">{t('No member connections.', '暂无成员连接。')}</p>
                    ) : (
                      <ul className="item-list item-list-bordered">
                        {connections.map(connection => (
                          <li className="item-row item-row-compact" key={connection.id}>
                            <div className="item-row-main">
                              <div className="item-row-title" style={{ fontSize: 'var(--text-sm)' }}>
                                <span>{connection.member}</span>
                                {connection.offline_until && (
                                  <StatusBadge tone="info" dot={false}>
                                    {t('Offline access', '离线访问')}
                                  </StatusBadge>
                                )}
                              </div>
                              <div className="item-row-meta">
                                <span>{connection.client}</span>
                                <span>·</span>
                                <span>{connection.scopes.join(' · ')}</span>
                              </div>
                            </div>
                            {active && (
                              <Form
                                zh={zh}
                                variant="danger-outline"
                                size="sm"
                                className="form-inline-action"
                                submit={t('Disconnect member', '撤销成员连接')}
                                action={() => change('/mcp/disconnect', { id: connection.id })}
                              />
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>

                {/* Pre-registered MCP Clients */}
                <div className="form-stack">
                  <h3 style={{ fontSize: '0.9rem' }}>
                    {t('Pre-registered MCP clients', '预登记 MCP 客户端')}
                  </h3>
                  {clients.length === 0 ? (
                    <p className="field-help">
                      {t('No pre-registered clients for this resource.', '此资源尚无预登记客户端。')}
                    </p>
                  ) : (
                    <div className="form-stack">
                      {clients.map(client => (
                        <div className="surface-inset" key={client.id}>
                          <div className="item-row-title">
                            <h4>{client.name}</h4>
                            {client.enabled ? (
                              <StatusBadge tone="success">{t('Enabled', '已启用')}</StatusBadge>
                            ) : (
                              <StatusBadge tone="danger">{t('Disabled', '已停用')}</StatusBadge>
                            )}
                            <StatusBadge tone={client.allow_offline ? 'info' : 'neutral'} dot={false}>
                              {client.allow_offline
                                ? t('Offline allowed', '允许离线访问')
                                : t('Offline disabled', '离线已停用')}
                            </StatusBadge>
                          </div>
                          <div className="kv-grid">
                            <div className="kv-item">
                              <span className="kv-label">{t('Client ID', '客户端 ID')}</span>
                              <code className="kv-value">{client.id}</code>
                            </div>
                            <div className="kv-item">
                              <span className="kv-label">{t('Exact callback', '精确回调')}</span>
                              <span className="kv-value mono" style={{ fontSize: '0.84rem' }}>
                                {client.redirect_uri}
                              </span>
                            </div>
                            <div className="kv-item">
                              <span className="kv-label">
                                {t('Token authentication method', '令牌认证方式')}
                              </span>
                              <code className="kv-value">{client.token_endpoint_auth_method}</code>
                            </div>
                            <div className="kv-item">
                              <span className="kv-label">{t('Scope ceiling', '权限上限')}</span>
                              <div className="tag-list">
                                {client.scopes.map(s => (
                                  <code key={s}>{s}</code>
                                ))}
                              </div>
                            </div>
                          </div>

                          <SecretRotation
                            object={client}
                            kind="mcp-client"
                            active={active}
                            zh={zh}
                            change={changeSecret}
                          />

                          {active && (
                            <div className="form-grid-2">
                              <Form
                                zh={zh}
                                variant="secondary"
                                size="sm"
                                key={String(client.allow_offline)}
                                submit={
                                  client.allow_offline
                                    ? t('Disable offline access', '停用离线访问')
                                    : t('Allow offline requests', '允许请求离线访问')
                                }
                                action={() =>
                                  change('/mcp/offline', {
                                    id: client.id,
                                    allowed: !client.allow_offline,
                                  })
                                }
                              >
                                {client.allow_offline && (
                                  <label className="check-row">
                                    <input required type="checkbox" />
                                    <span>
                                      {t(
                                        'Disconnect existing offline grants for this client.',
                                        '撤销此客户端现有的离线连接。',
                                      )}
                                    </span>
                                  </label>
                                )}
                              </Form>

                              <Form
                                zh={zh}
                                variant={client.enabled ? 'danger-outline' : 'secondary'}
                                size="sm"
                                submit={
                                  client.enabled
                                    ? t('Disable MCP client', '停用 MCP 客户端')
                                    : t('Enable MCP client', '启用 MCP 客户端')
                                }
                                action={() => toggle('client', client)}
                              >
                                {client.enabled && (
                                  <label className="check-row">
                                    <input required type="checkbox" />
                                    <span>
                                      {t(
                                        'Disconnect existing grants for this client.',
                                        '撤销此客户端的现有连接。',
                                      )}
                                    </span>
                                  </label>
                                )}
                              </Form>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {active && (
                    <details className="disclosure">
                      <summary>
                        <span>{t('Register MCP client', '登记 MCP 客户端')}</span>
                        <Icon name="chevron-down" size={16} />
                      </summary>
                      <div className="disclosure-body">
                        <Form
                          key={clientFormVersions[resource.id] ?? 0}
                          zh={zh}
                          submit={t('Register MCP client', '登记 MCP 客户端')}
                          action={async fields => {
                            await register(fields['client-name-' + resource.id], '/mcp/clients', {
                              name: fields['client-name-' + resource.id],
                              redirect_uri: fields['mcp-callback-' + resource.id],
                              resource: resource.id,
                              scopes: resource.scopes
                                .filter(scope => fields['limit-' + scope.scope] === 'on')
                                .map(scope => scope.scope),
                              allow_offline: fields['allow-offline'] === 'on',
                            });
                            setClientFormVersions(versions => ({
                              ...versions,
                              [resource.id]: (versions[resource.id] ?? 0) + 1,
                            }));
                          }}
                        >
                          <div className="form-grid-2">
                            <Field
                              name={'client-name-' + resource.id}
                              label={t('MCP client name', 'MCP 客户端名称')}
                            />
                            <Field
                              name={'mcp-callback-' + resource.id}
                              type="url"
                              mono
                              label={t('MCP callback URL', 'MCP 回调 URL')}
                            />
                          </div>
                          <label className="check-row">
                            <input name="allow-offline" type="checkbox" />
                            <span>
                              {t(
                                'Allow this client to request offline access',
                                '允许此客户端请求离线访问',
                              )}
                            </span>
                          </label>
                          <div className="surface-inset">
                            <span className="field-label">{t('Scope ceiling', '权限上限')}</span>
                            {resource.scopes.map(scope => (
                              <label className="check-row" key={scope.scope}>
                                <input type="checkbox" name={'limit-' + scope.scope} />
                                <span>
                                  <code>{scope.scope}</code> · {scope.description}
                                </span>
                              </label>
                            ))}
                          </div>
                        </Form>
                      </div>
                    </details>
                  )}
                </div>

                {/* Disable resource disclosure */}
                {active && resource.enabled && (
                  <details className="disclosure disclosure-danger">
                    <summary>
                      <span>{t('Disable resource', '停用资源')}</span>
                      <Icon name="chevron-down" size={16} />
                    </summary>
                    <div className="disclosure-body">
                      <Form
                        zh={zh}
                        variant="danger"
                        size="sm"
                        submit={t('Disable resource', '停用资源')}
                        action={() => toggle('resource', resource)}
                      >
                        <label className="check-row">
                          <input required type="checkbox" />
                          <span>
                            {t(
                              'Disconnect existing grants for this resource.',
                              '撤销此资源的现有连接。',
                            )}
                          </span>
                        </label>
                      </Form>
                    </div>
                  </details>
                )}
              </div>
            </section>
          );
        })
      )}

      {/* Register MCP Resource ModalDialog */}
      <ModalDialog
        open={registerModalOpen}
        onClose={() => setRegisterModalOpen(false)}
        zh={zh}
        title={t('Register an MCP resource', '登记 MCP 资源')}
        description={t(
          'Define a protected MCP resource URI and its OAuth scopes to issue introspection credentials.',
          '填写受保护的 MCP 资源 URI 及其权限范围，以签发资源自省凭据。',
        )}
      >
        <div className="form-stack">
          {modalReauth}
          <Form
            key={resourceFormVersion}
            zh={zh}
            submit={t('Register resource', '登记资源')}
          extraActions={
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setRegisterModalOpen(false)}
            >
              {t('Cancel', '取消')}
            </button>
          }
          action={async fields => {
            await register(fields['resource-name'], '/mcp/resources', {
              name: fields['resource-name'],
              uri: fields.uri,
              scopes: parseDefinitions(fields.scopes),
            });
            setResourceFormVersion(v => v + 1);
            setRegisterModalOpen(false);
          }}
        >
          <Field
            name="resource-name"
            label={t('Resource name', '资源名称')}
            placeholder={t('e.g. Docs Search MCP', '例如：文档检索 MCP')}
          />
          <Field
            name="uri"
            type="url"
            mono
            label={t('Exact MCP resource URI', '准确 MCP 资源 URI')}
            placeholder="https://mcp.example.org/v1"
          />
          <div className="field field-full">
            <Label.Root className="field-label" htmlFor="mcp-resource-scopes">
              {t('Scopes and descriptions', '权限范围及说明')}
            </Label.Root>
            <textarea
              id="mcp-resource-scopes"
              name="scopes"
              className="textarea mono"
              required
              rows={3}
              maxLength={4096}
              placeholder="docs:read Search knowledge base documents"
              aria-describedby="scope-format"
            />
              <p id="scope-format" className="field-help">
                {t(
                  'Enter a scope identifier, a space, and its action description on each line.',
                  '每行输入权限标识、一个空格及操作说明。',
                )}
              </p>
            </div>
          </Form>
        </div>
      </ModalDialog>
    </div>
  );
}

type Consent = {
  status: 'login' | 'consent' | 'unavailable';
  client: string;
  resource: string;
  uri: string;
  callback: string;
  project: string;
  offline: boolean;
  email?: string;
  review?: string;
  scopes?: Scope[];
};

export function McpConsent() {
  const { lang, setLang, t, zh } = useLanguage();
  const transaction = new URLSearchParams(location.search).get('transaction');
  const path = projectApi + '/mcp/consent';
  const pending = usePendingAuthorization<Consent>(
    path + '?transaction=' + encodeURIComponent(transaction ?? ''),
  );
  const { request, error, failed, checking, blocked, refresh } = pending;

  async function act(action: () => Promise<void>) {
    if (!pending.canSubmit()) return;
    try {
      await action();
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      if (err.message === 'invalid_authorization') pending.fail(err);
      else if (err.message === 'authorization_context_changed') refresh();
      else throw err;
    }
  }

  function decide(allow: boolean, offline = false) {
    return act(async () => {
      const response = await api<{ location: string }>(path, {
        transaction,
        allow,
        offline,
        review: request?.review,
      });
      location.assign(response.location);
    });
  }

  return (
    <>
      <Topbar projectName={request?.project || pending.project || undefined} lang={lang} onLangChange={setLang} />
      <main className="auth-stage">
        <section className="auth-card">
          <div className="auth-header">
            <span className="auth-context-chip">
              <Icon name="plug" size={14} />
              {t('MCP Authorization Request', 'MCP 授权请求')}
            </span>
            <h1>
              {request
                ? t(`Connect ${request.client}`, `连接 ${request.client}`)
                : t('Connect an MCP client', '连接 MCP 客户端')}
            </h1>
            {request && (
              <p className="card-description">
                {t(
                  'Review the requesting client, target resource, and exact permissions before approving.',
                  '批准前请核对请求方、目标资源和具体权限范围。',
                )}
              </p>
            )}
          </div>

          {Boolean(error) && (
            <Callout tone="danger" role="alert">
              {failed
                ? t(
                    'This MCP request has expired or changed. Start again from the client.',
                    '此 MCP 请求已过期或发生变化，请从客户端重新发起。',
                  )
                : message(error, zh)}
            </Callout>
          )}

          {checking && (
            <div className="callout callout-info" role="status">
              <span className="spinner" aria-hidden="true" />
              <div className="callout-body">
                {t('Checking sign-in…', '正在核验登录状态…')}
              </div>
            </div>
          )}

          {Boolean(error) && !failed && (
            <button type="button" className="btn btn-secondary btn-full" onClick={refresh}>
              <Icon name="refresh" size={16} />
              {t('Retry sign-in check', '重新核验登录状态')}
            </button>
          )}

          {request && !failed && (
            <>
              <div className="surface-inset">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span className="kv-label">{t('Requesting client', '请求方')}</span>
                    <strong className="kv-value">{request.client}</strong>
                  </div>
                  <div className="kv-item">
                    <span className="kv-label">{t('Target resource', '目标资源')}</span>
                    <strong className="kv-value">{request.resource}</strong>
                    <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                      {request.uri}
                    </span>
                  </div>
                  <div className="kv-item">
                    <span className="kv-label">{t('Callback URL', '回调地址')}</span>
                    <span className="kv-value mono" style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                      {request.callback}
                    </span>
                  </div>
                  {request.email && (
                    <div className="kv-item">
                      <span className="kv-label">{t('Signed-in account', '登录账号')}</span>
                      <strong className="kv-value">{request.email}</strong>
                    </div>
                  )}
                </div>
              </div>

              {request.scopes && (
                <div>
                  <h2 style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>
                    {t('Requested operations', '请求的操作')}
                  </h2>
                  <ul className="scope-list">
                    {request.scopes.map(item => (
                      <li className="scope-item" key={item.scope}>
                        <span>{item.description}</span>
                        <code>{item.scope}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {request.status === 'login' && (
                <>
                  <Callout tone="info">
                    {t(
                      'Sign in to review this connection request.',
                      '请登录以核对此连接请求。',
                    )}
                  </Callout>
                  <PasskeyLogin
                    base={projectApi}
                    zh={zh}
                    disabled={blocked}
                    canSubmit={pending.canSubmit}
                    done={refresh}
                  />
                  {hasPasskeySupport() && (
                    <div className="or-divider">
                      <span>{t('or sign in with password', '或使用邮箱和密码登录')}</span>
                    </div>
                  )}
                  <Form
                    zh={zh}
                    fullWidth
                    disabled={blocked}
                    submit={t('Sign in', '登录')}
                    action={async fields => {
                      if (!pending.canSubmit()) return;
                      await api(projectApi + '/login', fields);
                      refresh();
                    }}
                  >
                    <Field
                      name="email"
                      type="email"
                      label={t('Email', '邮箱')}
                      autocomplete="username"
                    />
                    <PasswordField
                      name="password"
                      label={t('Password', '密码')}
                      autoComplete="current-password"
                      zh={zh}
                    />
                  </Form>
                </>
              )}

              {request.status === 'unavailable' && (
                <Callout tone="warning" role="status">
                  {t(
                    'Your account cannot grant all requested operations. Ask your project administrator for access.',
                    '当前账号无法授权全部请求操作，请联系项目管理员。',
                  )}
                </Callout>
              )}

              {request.status === 'consent' && (
                <Form
                  key={request.review}
                  zh={zh}
                  fullWidth
                  disabled={blocked}
                  submit={t('Allow connection', '允许连接')}
                  action={fields => decide(true, fields.offline === 'on')}
                >
                  {request.offline && (
                    <label
                      className="check-row"
                      style={{
                        padding: '0.65rem 0.8rem',
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--border-subtle)',
                        background: 'var(--bg-surface-subtle)',
                      }}
                    >
                      <input name="offline" type="checkbox" />
                      <span>
                        {t(
                          'Allow this client to use the listed permissions after I leave, for up to 30 days.',
                          '允许此客户端在我离开后继续使用以上权限，最长 30 天。',
                        )}
                      </span>
                    </label>
                  )}
                </Form>
              )}

              <div className="btn-stack">
                {request.review && (
                  <Form
                    zh={zh}
                    variant="secondary"
                    fullWidth
                    disabled={blocked}
                    submit={t('Switch account', '切换账号')}
                    action={() =>
                      act(async () => {
                        await api(projectApi + '/mcp/switch-account', {
                          transaction,
                          review: request.review,
                        });
                        refresh();
                      })
                    }
                  />
                )}
                <Form
                  zh={zh}
                  variant="danger-outline"
                  fullWidth
                  disabled={blocked}
                  submit={t('Deny connection', '拒绝连接')}
                  action={() => decide(false)}
                />
              </div>
            </>
          )}

          <div style={{ textAlign: 'center' }}>
            <a href="/account" style={{ fontSize: 'var(--text-sm)' }}>
              {t('Back to your account', '返回账号')}
            </a>
          </div>
        </section>
      </main>
    </>
  );
}

export type McpConnection = {
  id: string;
  client: string;
  resource: string;
  uri: string;
  scopes: string[];
  offline_until: string | null;
  offline_status: 'pending' | 'active' | 'ended' | null;
};

export function McpConnections({
  zh,
  connections,
  disabled,
  disconnect,
}: {
  zh: boolean;
  connections: McpConnection[];
  disabled: boolean;
  disconnect: (id: string) => Promise<void>;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  if (connections.length === 0) return null;

  return (
    <section className="card">
      <div className="card-header">
        <div className="card-header-copy">
          <h2>{t('Connected MCP tools', '已连接的 MCP 工具')}</h2>
          <p className="card-description">
            {t(
              'Third-party tool authorizations you have granted on this project.',
              '你在此项目中授权的第三方 MCP 工具连接，可随时撤销。',
            )}
          </p>
        </div>
      </div>
      <ul className="item-list">
        {connections.map(connection => (
          <li className="item-row" key={connection.id}>
            <div className="item-row-main">
              <div className="item-row-title">
                <span>{connection.client}</span>
                {connection.offline_status === 'pending' && (
                  <StatusBadge tone="warning">
                    {t('Offline access pending', '离线访问待激活')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'active' && (
                  <StatusBadge tone="info">
                    {t('Offline access active', '离线访问生效中')}
                  </StatusBadge>
                )}
                {connection.offline_status === 'ended' && (
                  <StatusBadge tone="neutral">
                    {t('Offline access ended', '离线访问已结束')}
                  </StatusBadge>
                )}
              </div>
              <div className="item-row-meta">
                <span>{connection.resource}</span>
                <code>{connection.uri}</code>
                <span>·</span>
                <span>{connection.scopes.join(' · ')}</span>
              </div>
              {connection.offline_status === 'pending' && (
                <p className="field-help">
                  {t(
                    'Offline access approved. Waiting for the client to redeem the authorization code.',
                    '已同意离线访问，正在等待客户端兑换授权码。',
                  )}
                </p>
              )}
              {connection.offline_status === 'active' && connection.offline_until && (
                <p className="field-help">
                  {t(
                    'This client can use these permissions while you are away until',
                    '该客户端可在你离开后继续使用以上权限，截止时间为',
                  )}{' '}
                  <time dateTime={connection.offline_until}>
                    {new Date(connection.offline_until).toLocaleString(zh ? 'zh-CN' : 'en')}
                  </time>
                  .
                </p>
              )}
              {connection.offline_status === 'ended' && (
                <p className="field-help">{t('Offline access has ended.', '离线访问已结束。')}</p>
              )}
            </div>
            <Form
              zh={zh}
              variant="danger-outline"
              size="sm"
              className="form-inline-action"
              disabled={disabled}
              submit={t('Disconnect', '撤销连接')}
              action={() => disconnect(connection.id)}
            />
          </li>
        ))}
      </ul>
    </section>
  );
}
