import { useEffect, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import {
  ApiError,
  Callout,
  CopyValueField,
  Field,
  Form,
  Icon,
  message,
  SingleLoginDomainField,
  StatusBadge,
} from './shared';

export type DomainProject = {
  id: string;
  name: string;
  host: string | null;
  candidate_host: string | null;
  state: 'draft' | 'active' | 'suspended' | 'retired';
  issuer: string | null;
  domain_external: boolean;
  domain_operator_bound: boolean;
  domain_verified: boolean;
  domain_live: boolean;
  domain_revision: string;
  domain_deadline: string | null;
};

export type DomainRecord = { name: string; type: 'TXT'; value: string };

export function DomainPanel({
  project,
  instance,
  zh,
  change,
  bindDraft,
  reserveDraft,
  websites,
  preconfiguredHosts = [],
  record,
  recordStatus,
  refresh,
  onOpenApplications,
}: {
  project: DomainProject;
  instance: boolean;
  zh: boolean;
  websites: string[];
  preconfiguredHosts?: string[];
  record?: DomainRecord | null;
  recordStatus: 'checking' | 'ready' | 'unavailable';
  refresh: () => void;
  onOpenApplications?: () => void;
  change: <T = void>(action: string, body: unknown) => Promise<T>;
  bindDraft: (name: string, host: string) => Promise<void>;
  reserveDraft: (name: string, host: string, operation: 'start' | 'replace') => Promise<void>;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const draft = project.state === 'draft';
  const active = project.state === 'active';
  const paused = project.state === 'suspended';
  const retired = project.state === 'retired';
  const awaitingTxt = project.domain_live && project.domain_external && !project.domain_verified;
  const awaitingProbe = (draft || paused) && project.domain_live && project.domain_verified;

  // Draft editing state (preserved across recent_login_required reauth)
  const [draftName, setDraftName] = useState(project.name);
  const [draftHost, setDraftHost] = useState(project.candidate_host ?? '');
  const [confirmBind, setConfirmBind] = useState(false);
  const [confirmResume, setConfirmResume] = useState(false);
  const [draftBusy, setDraftBusy] = useState<'bind' | 'save' | null>(null);
  const [draftError, setDraftError] = useState<unknown>();
  const [draftSaved, setDraftSaved] = useState(false);

  // Sync draft form inputs when the project or server revision changes
  useEffect(() => {
    setDraftName(project.name);
    setDraftHost(project.candidate_host ?? '');
    setConfirmBind(false);
    setConfirmResume(false);
    setDraftSaved(false);
  }, [project.id, project.name, project.candidate_host, project.domain_revision, project.state]);

  // Clear recent_login_required error after step-up reauth completes
  useEffect(() => {
    if (!(draftError instanceof ApiError) || draftError.message !== 'recent_login_required') return;
    const clear = () => setDraftError(undefined);
    window.addEventListener('signstead-console-reauthenticated', clear);
    return () => window.removeEventListener('signstead-console-reauthenticated', clear);
  }, [draftError]);

  // Active or in-progress external check on a draft
  const draftHasExternalCheck =
    draft &&
    Boolean(project.host) &&
    (project.domain_live || (project.domain_external && !project.domain_operator_bound));

  // Paused project direct resume vs external re-check
  const pausedCanDirectResume = paused && (project.domain_operator_bound || !project.domain_external);
  const pausedRequiresExternalRecheck = paused && project.domain_external && !project.domain_operator_bound;

  const trimmedName = draftName.trim();
  const trimmedHost = draftHost.trim();
  const activeHostDisplay = trimmedHost || project.candidate_host || project.host || '';

  async function handleDirectBind() {
    if (draftBusy || !trimmedName || !trimmedHost || !confirmBind) return;
    setDraftBusy('bind');
    setDraftError(undefined);
    setDraftSaved(false);
    try {
      await bindDraft(trimmedName, trimmedHost);
      setConfirmBind(false);
    } catch (err) {
      setDraftError(err);
      if (err instanceof ApiError && err.status === 409) {
        setConfirmBind(false);
      }
    } finally {
      setDraftBusy(null);
    }
  }

  async function handleSaveDraftDetails() {
    if (draftBusy || !trimmedName) return;
    setDraftBusy('save');
    setDraftError(undefined);
    setDraftSaved(false);
    try {
      await change('/domain/proposal', { name: trimmedName, host: trimmedHost });
      setDraftSaved(true);
    } catch (err) {
      setDraftError(err);
    } finally {
      setDraftBusy(null);
    }
  }

  const formatDeadline = (iso: string) =>
    new Date(iso).toLocaleString(zh ? 'zh-CN' : 'en', {
      dateStyle: 'medium',
      timeStyle: 'short',
    });

  const renderTxtRecordBlock = () => (
    <>
      <p className="field-help">
        {t(
          'Publish this record or send all three fields to the person who manages DNS, and point the login host via A, AAAA, or CNAME to your HTTPS ingress.',
          '请发布此记录，或将名称、类型和值交给 DNS 管理员，并按实例入口配置 A、AAAA 或 CNAME 解析。',
        )}
      </p>
      {record ? (
        <div className="surface-inset">
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-label">{t('TXT record name', 'TXT 记录名称')}</span>
              <code className="kv-value">{record.name}</code>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('Record type', '记录类型')}</span>
              <code className="kv-value">{record.type}</code>
            </div>
          </div>
          <CopyValueField
            key={project.domain_revision}
            zh={zh}
            label={t('TXT record value', 'TXT 记录值')}
            value={record.value}
          />
        </div>
      ) : recordStatus === 'checking' ? (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            {t('Checking the current TXT record…', '正在核对当前 TXT 记录…')}
          </div>
        </div>
      ) : recordStatus === 'unavailable' ? (
        <Callout tone="warning">
          {t(
            'Could not check the current TXT record. Refresh domain status to try again.',
            '无法核对当前 TXT 记录，请刷新域名状态后重试。',
          )}
        </Callout>
      ) : (
        <Callout tone="warning">
          {instance
            ? t(
                'The current value is unavailable. Replace the TXT challenge to show a fresh record here.',
                '当前记录值不可用，请更换 TXT 挑战以显示新记录。',
              )
            : t(
                'Ask the instance administrator to replace the TXT challenge. The new record will appear here.',
                '请让实例管理员更换 TXT 挑战。新记录会显示在这里。',
              )}
        </Callout>
      )}
    </>
  );

  const renderExternalStepper = (isPausedFlow: boolean) => {
    const step1Done = project.domain_live;
    const step2Done = project.domain_live && project.domain_verified;
    const step2Active = awaitingTxt;
    const step3Active = awaitingProbe;
    const startOrReplaceAction = () =>
      isPausedFlow
        ? change('/domain/recheck', {
            host: project.host,
            revision: project.domain_revision,
            operation: awaitingTxt ? 'replace' : 'start',
          })
        : reserveDraft(
            trimmedName || project.name,
            trimmedHost || project.candidate_host || project.host || '',
            awaitingTxt ? 'replace' : 'start',
          );

    return (
      <ol className="stepper">
        {/* Step 1: Reserve / Start review */}
        <li className={`step-item${step1Done ? ' is-done' : ' is-active'}`}>
          <span className="step-num">
            {step1Done ? <Icon name="check" size={14} /> : '1'}
          </span>
          <div className="step-content">
            <div className="step-title">
              {isPausedFlow
                ? t('1. Start same-domain review', '1. 启动原域复核')
                : t('1. Reserve domain for 24 hours', '1. 占位域名 24 小时')}
            </div>
            {project.domain_deadline && project.domain_live && (
              <p className="field-help">
                {t('Reserved:', '已占位：')} <code>{project.host}</code> ·{' '}
                {t('Check expires', '检查到期')}{' '}
                <time dateTime={project.domain_deadline}>{formatDeadline(project.domain_deadline)}</time>
              </p>
            )}
            {project.domain_deadline && !project.domain_live && (
              <Callout tone="warning">
                {t(
                  'This check expired. Start another check to continue.',
                  '此检查已过期，请重新开始检查。',
                )}
              </Callout>
            )}
            {instance && (
              <div className="btn-group">
                {((!isPausedFlow && (trimmedHost || project.candidate_host) && (!project.domain_live || awaitingTxt)) ||
                  (isPausedFlow && (!project.domain_live || awaitingTxt))) && (
                  <Form
                    zh={zh}
                    variant={step1Done ? 'secondary' : 'primary'}
                    size="sm"
                    className="form-inline-action"
                    submit={
                      awaitingTxt
                        ? t('Replace TXT challenge', '更换 TXT 挑战')
                        : isPausedFlow
                          ? t('Start same-domain review', '开始原域复核')
                          : t('Reserve domain for 24 hours', '占位域名 24 小时')
                    }
                    action={startOrReplaceAction}
                  />
                )}
                {!isPausedFlow && project.host && (
                  <Form
                    zh={zh}
                    variant="danger-outline"
                    size="sm"
                    className="form-inline-action"
                    submit={t('Release domain reservation', '释放域名占位')}
                    action={() =>
                      change('/domain/release', {
                        host: project.host,
                        revision: project.domain_revision,
                      })
                    }
                  />
                )}
              </div>
            )}
          </div>
        </li>

        {/* Step 2: DNS TXT verification */}
        <li className={`step-item${step2Done ? ' is-done' : step2Active ? ' is-active' : ''}`}>
          <span className="step-num">
            {step2Done ? <Icon name="check" size={14} /> : '2'}
          </span>
          <div className="step-content">
            <div className="step-title">
              {t('2. Publish and verify DNS TXT record', '2. 发布并核验 DNS TXT 记录')}
            </div>
            {step2Done ? (
              <Callout tone="success" role="status">
                {t(
                  'Domain ownership confirmed. Check the HTTPS route to continue.',
                  '域名所有权已确认，请继续验证 HTTPS 路由。',
                )}
              </Callout>
            ) : awaitingTxt ? (
              <>
                {renderTxtRecordBlock()}
                {instance && (
                  <Form
                    zh={zh}
                    variant="primary"
                    size="sm"
                    submit={t('Verify DNS TXT', '验证 DNS TXT')}
                    action={() => change('/domain/verify', {})}
                  />
                )}
              </>
            ) : (
              <p className="field-help">
                {t(
                  'Available once a 24-hour reservation is active.',
                  '启动 24 小时域名占位后，将在此显示需要发布的 TXT 记录。',
                )}
              </p>
            )}
          </div>
        </li>

        {/* Step 3: HTTPS probe & activate/resume */}
        <li className={`step-item${step3Active ? ' is-active' : ''}`}>
          <span className="step-num">3</span>
          <div className="step-content">
            <div className="step-title">
              {isPausedFlow
                ? t('3. Confirm public HTTPS probe & resume', '3. 确认公网 HTTPS 探测并恢复')
                : t('3. Confirm public HTTPS probe & activate', '3. 确认公网 HTTPS 探测并激活')}
            </div>
            {instance && project.host && awaitingProbe ? (
              <>
                <p className="field-help">
                  {t(
                    'From the public access path, confirm a trusted certificate and a direct HTTPS response on this exact host. Copy the probe response.',
                    '请沿公网访问链路确认此域名证书受信且 HTTPS 直接返回探测内容，然后复制响应。',
                  )}
                </p>
                <div>
                  <a
                    className="btn btn-secondary btn-sm"
                    href={`https://${project.host}/.well-known/signstead-domain-verify`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    <Icon name="external" size={15} />
                    {t('Open HTTPS probe', '打开 HTTPS 探测')}
                  </a>
                </div>
                <Form
                  key={project.state + project.host + (project.domain_deadline ?? '')}
                  zh={zh}
                  variant="primary"
                  submit={isPausedFlow ? t('Confirm and resume', '确认并恢复') : t('Confirm and activate', '确认并激活')}
                  action={fields => change(isPausedFlow ? '/domain/resume' : '/activate', fields)}
                >
                  <Field name="probe" label={t('Probe response', '探测响应')} autocomplete="off" mono />
                </Form>
              </>
            ) : (
              <p className="field-help">
                {t(
                  'Unlocks after DNS TXT ownership is verified. Open the probe URL over trusted HTTPS and submit the response.',
                  'DNS TXT 核验通过后解锁：通过公网受信 HTTPS 打开探测地址并提交响应值。',
                )}
              </p>
            )}
          </div>
        </li>
      </ol>
    );
  };

  return (
    <section className="card">
      <div className="card-header">
        <div className="card-header-copy">
          <h2>{t('Login domain', '登录域名')}</h2>
          <p className="card-description">
            {active
              ? t(
                  'Members sign in at this HTTPS address and applications discover OIDC metadata from it.',
                  '成员通过此 HTTPS 地址登录，应用从此地址读取 OIDC 元数据。',
                )
              : paused
                ? t(
                    'Sign-in on this login domain is paused. Resume when HTTPS routing is ready.',
                    '此登录域名已暂停。确认 HTTPS 路由就绪后即可恢复登录。',
                  )
                : retired
                  ? t(
                      'This project and its login domain have been permanently retired.',
                      '此项目及其登录域名已永久退役。',
                    )
                  : t(
                      'Bind an HTTPS domain to activate member sign-in and OIDC discovery for this project.',
                      '为此项目绑定 HTTPS 登录域名以启用成员登录与 OIDC 服务。',
                    )}
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={refresh}>
          <Icon name="refresh" size={15} />
          {t('Refresh domain status', '刷新域名状态')}
        </button>
      </div>

      <div className="card-body">
        {/* ======================== DRAFT (INSTANCE ADMIN) ======================== */}
        {draft && instance && (
          draftHasExternalCheck ? (
            <>
              <Callout
                tone="info"
                title={t('External domain check is active', '外部域名核验进行中')}
              >
                <div className="form-stack" style={{ gap: '0.65rem' }}>
                  <span>
                    {t(
                      `The hostname ${project.host} is currently reserved for external DNS TXT & HTTPS verification. If you control this domain yourself, release the check to switch to one-step direct binding.`,
                      `域名 ${project.host} 当前正处于外部 DNS TXT 与 HTTPS 核验流程。如果此域名由你自己控制，可先释放外部核验并改用直接绑定。`,
                    )}
                  </span>
                  <div>
                    <Form
                      zh={zh}
                      variant="secondary"
                      size="sm"
                      className="form-inline-action"
                      submit={t('Release check & switch to direct binding', '释放外部核验并改用直接绑定')}
                      action={() =>
                        change('/domain/release', {
                          host: project.host,
                          revision: project.domain_revision,
                        })
                      }
                    />
                  </div>
                </div>
              </Callout>

              {renderExternalStepper(false)}
            </>
          ) : (
            <>
              <div className="form-grid-2">
                <div className="field field-full">
                  <Label.Root className="field-label" htmlFor="draft-name">
                    {t('Project name', '项目名称')}
                  </Label.Root>
                  <input
                    id="draft-name"
                    name="draft-name"
                    className="input"
                    value={draftName}
                    onChange={e => {
                      setDraftName(e.target.value);
                      setDraftSaved(false);
                    }}
                  />
                </div>
                <SingleLoginDomainField
                  id="candidate-host"
                  name="candidate-host"
                  value={draftHost}
                  onChange={host => {
                    setDraftHost(host);
                    setDraftSaved(false);
                  }}
                  preconfiguredHosts={preconfiguredHosts}
                  zh={zh}
                  optional={false}
                />
              </div>

              <Callout
                tone="info"
                title={t('Confirm your HTTPS routing before direct activation', '直接启用前请确认 HTTPS 入口已配置')}
              >
                {activeHostDisplay
                  ? t(
                      `As an instance administrator managing your own domain, you can bind and activate ${activeHostDisplay} directly—Signstead will not run a DNS TXT check or HTTPS probe. Confirm that DNS and your HTTPS reverse proxy (e.g. Caddy) route this hostname to Signstead.`,
                      `作为管理自有域名的实例管理员，你可以直接绑定并启用 ${activeHostDisplay}，Signstead 不会运行 DNS TXT 或 HTTPS 探测。请确认 DNS 及 HTTPS 反向代理（如 Caddy）已将该域名指向本实例。`,
                    )
                  : t(
                      'Enter the login domain above. As an instance administrator managing your own domain, you can bind and activate it directly once DNS and HTTPS routing point to Signstead.',
                      '请在上方填写登录域名。确认 DNS 与 HTTPS 路由已指向本实例后，即可一步直接绑定并启用。',
                    )}
              </Callout>

              <div className="surface-inset">
                <label className="check-row">
                  <input
                    type="checkbox"
                    name="confirm_operator_bind"
                    checked={confirmBind}
                    onChange={e => setConfirmBind(e.target.checked)}
                  />
                  <span>
                    {activeHostDisplay
                      ? t(
                          `I control ${activeHostDisplay} and confirm its HTTPS routing and certificate point to this Signstead instance. (No DNS or HTTPS probe runs for direct binding.)`,
                          `我控制 ${activeHostDisplay}，并确认其 HTTPS 路由与证书已指向本 Signstead 实例。（直接绑定不会运行 DNS 或 HTTPS 探测。）`,
                        )
                      : t(
                          'I control this domain and confirm its HTTPS routing and certificate point to this Signstead instance. (No DNS or HTTPS probe runs for direct binding.)',
                          '我控制此域名，并确认其 HTTPS 路由与证书已指向本 Signstead 实例。（直接绑定不会运行 DNS 或 HTTPS 探测。）',
                        )}
                  </span>
                </label>
              </div>

              {Boolean(draftError) && (
                <Callout tone="danger" role="alert">
                  {message(draftError, zh)}
                </Callout>
              )}

              {draftSaved && (
                <Callout tone="success" role="status">
                  {t('Draft details saved.', '草稿信息已保存。')}
                </Callout>
              )}

              <div className="btn-group">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={draftBusy !== null || !trimmedName || !trimmedHost || !confirmBind}
                  onClick={() => void handleDirectBind()}
                >
                  {draftBusy === 'bind' ? (
                    <span className="spinner" aria-hidden="true" />
                  ) : (
                    <Icon name="shield" size={16} />
                  )}
                  {draftBusy === 'bind'
                    ? t('Activating…', '正在启用…')
                    : t('Confirm & activate domain', '确认并直接启用域名')}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={draftBusy !== null || !trimmedName}
                  onClick={() => void handleSaveDraftDetails()}
                >
                  {draftBusy === 'save'
                    ? t('Saving…', '正在保存…')
                    : t('Save draft details', '保存草稿信息')}
                </button>
              </div>

              <details className="disclosure">
                <summary>
                  <span>
                    {t(
                      'Domain managed by someone else? Verify with DNS TXT & HTTPS collaboration',
                      '域名由外部管理者维护？使用 DNS TXT 与 HTTPS 协作核验',
                    )}
                  </span>
                  <Icon name="chevron-down" size={16} />
                </summary>
                <div className="disclosure-body">
                  <p className="card-description">
                    {t(
                      'Use this three-step workflow when an external DNS owner must confirm domain delegation before activation.',
                      '当域名由外部 DNS 管理员维护时，可通过以下三步协作确认归属并启用。',
                    )}
                  </p>
                  {renderExternalStepper(false)}
                </div>
              </details>
            </>
          )
        )}

        {/* ======================== DRAFT (DELEGATED ADMIN) ======================== */}
        {draft && !instance && (
          <>
            <Callout
              tone="info"
              title={t('Waiting for instance administrator', '等待实例管理员完成绑定')}
            >
              {t(
                'You can propose or update the draft project name and login domain. An instance administrator completes domain activation.',
                '作为委派的项目管理员，你可以提报项目名称与拟用登录域名；由实例管理员完成绑定或核验后即可启用。',
              )}
            </Callout>
            <Form
              key={project.candidate_host ?? ''}
              zh={zh}
              variant="secondary"
              submit={t('Save draft proposal', '保存草稿提报')}
              action={fields =>
                change('/domain/proposal', {
                  name: fields['draft-name'],
                  host: fields['candidate-host'],
                })
              }
            >
              <div className="form-grid-2">
                <Field
                  name="draft-name"
                  label={t('Draft project name', '草稿项目名称')}
                  initial={project.name}
                />
                <Field
                  name="candidate-host"
                  label={t('Proposed login domain', '拟用登录域名')}
                  initial={project.candidate_host ?? ''}
                  required={false}
                  readOnly={project.domain_live}
                  mono
                  placeholder="id.example.org"
                  help={
                    project.domain_live
                      ? t(
                          'A reservation is active. An instance administrator must release it before the candidate can change.',
                          '当前已有占位。更改候选域名前，请由实例管理员释放占位。',
                        )
                      : undefined
                  }
                />
              </div>
            </Form>
            {awaitingTxt && (
              <div className="form-stack">
                <h3>{t('Verify domain ownership', '验证域名所有权')}</h3>
                {renderTxtRecordBlock()}
              </div>
            )}
          </>
        )}

        {/* ======================== ACTIVE ======================== */}
        {active && (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('Issuer URL', 'OIDC 签发方 (Issuer)')}</span>
                <div className="kv-value mono">{project.issuer ?? `https://${project.host}`}</div>
              </div>
              <div className="kv-item">
                <span className="kv-label">{t('Domain binding', '域名绑定方式')}</span>
                <div className="kv-value" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                  <StatusBadge tone="success">{t('Active', '已激活')}</StatusBadge>
                  <StatusBadge tone="info" dot={false}>
                    {project.domain_operator_bound
                      ? t('Operator bound', '管理员直接绑定')
                      : t('Verified', '已核验')}
                  </StatusBadge>
                </div>
              </div>
            </div>

            {project.issuer && (
              <CopyValueField
                zh={zh}
                label={t('OIDC discovery URL', 'OIDC 发现文档地址')}
                value={`${project.issuer}/.well-known/openid-configuration`}
                help={t(
                  'Paste this URL into your application OIDC configuration. The login domain and issuer remain frozen after activation.',
                  '将此地址填入待接入应用的 OIDC 配置中。激活后登录域名与签发方保持冻结。',
                )}
              />
            )}

            <div className="btn-group">
              {project.issuer && (
                <a
                  className="btn btn-secondary btn-sm"
                  href={`${project.issuer}/.well-known/openid-configuration`}
                  target="_blank"
                  rel="noreferrer"
                >
                  <Icon name="external" size={15} />
                  {t('Open OIDC discovery', '打开 OIDC 发现文档')}
                </a>
              )}
              {onOpenApplications && (
                <button type="button" className="btn btn-primary btn-sm" onClick={onOpenApplications}>
                  <Icon name="plus" size={15} />
                  {t('Connect an application', '接入新应用')}
                </button>
              )}
            </div>
          </>
        )}

        {/* ======================== PAUSED ======================== */}
        {paused && (
          <>
            <Callout
              tone="warning"
              title={t('Sign-in is paused for this project', '此项目登录已暂停')}
            >
              {t(
                'All Signstead sessions, pending member invitations, and protocol tokens were revoked when paused. Members and application assignments are preserved.',
                '暂停时已吊销项目会话、待接受邀请及协议令牌；成员账号与应用分配记录仍完整保留。',
              )}
            </Callout>

            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('Login domain', '登录域名')}</span>
                <div className="kv-value mono">{project.host ?? '—'}</div>
              </div>
              {project.issuer && (
                <div className="kv-item">
                  <span className="kv-label">{t('Issuer URL', '签发方')}</span>
                  <div className="kv-value mono">{project.issuer}</div>
                </div>
              )}
            </div>

            {websites.length > 0 && (
              <div className="surface-inset">
                <strong style={{ fontSize: 'var(--text-sm)' }}>
                  {t('Websites to notify', '待通知的网站')}
                </strong>
                <div className="tag-list">
                  {websites.map((name, i) => (
                    <span className="tag" key={i}>
                      {name}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {instance && pausedCanDirectResume && project.host && (
              <Form
                zh={zh}
                variant="primary"
                submitIcon="shield"
                disabled={!confirmResume}
                submit={t('Confirm & resume domain', '确认并直接恢复域名')}
                action={async () => {
                  try {
                    await change('/domain/bind', {
                      host: project.host,
                      revision: project.domain_revision,
                    });
                    setConfirmResume(false);
                  } catch (err) {
                    if (err instanceof ApiError && err.status === 409) setConfirmResume(false);
                    throw err;
                  }
                }}
              >
                <div className="surface-inset">
                  <label className="check-row">
                    <input
                      type="checkbox"
                      name="confirm_operator_resume"
                      checked={confirmResume}
                      onChange={e => setConfirmResume(e.target.checked)}
                    />
                    <span>
                      {t(
                        `I confirm ${project.host} still points to this Signstead instance over HTTPS and is ready to resume sign-in.`,
                        `我确认 ${project.host} 仍通过 HTTPS 指向本实例，可立即恢复登录。`,
                      )}
                    </span>
                  </label>
                </div>
              </Form>
            )}

            {instance && pausedRequiresExternalRecheck && renderExternalStepper(true)}
          </>
        )}

        {/* ======================== RETIRED ======================== */}
        {retired && (
          <>
            <Callout tone="warning" title={t('Project permanently retired', '项目已永久退役')}>
              {t(
                'Retirement is permanent. Sign-in is permanently disabled and the login domain cannot be reused by another project.',
                '退役不可逆转。登录已永久停用，该登录域名不会自动释放给其他项目。',
              )}
            </Callout>
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('Retired login domain', '已退役登录域名')}</span>
                <div className="kv-value mono">{project.host ?? '—'}</div>
              </div>
              {project.issuer && (
                <div className="kv-item">
                  <span className="kv-label">{t('Former issuer', '原签发方')}</span>
                  <div className="kv-value mono">{project.issuer}</div>
                </div>
              )}
            </div>
            {websites.length > 0 && (
              <div className="surface-inset">
                <strong style={{ fontSize: 'var(--text-sm)' }}>
                  {t('Websites to notify', '待通知的网站')}
                </strong>
                <div className="tag-list">
                  {websites.map((name, i) => (
                    <span className="tag" key={i}>
                      {name}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
