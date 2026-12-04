import { useI18n } from './i18n/context';
import { useEffect, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import {
  ApiError,
  ReauthCancelledError,
  Callout,
  CopyValueField,
  Field,
  Form,
  Icon,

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

  change,
  bindDraft,
  reserveDraft,
  integrations,
  preconfiguredHosts = [],
  record,
  recordStatus,
  refresh,
}: {
  project: DomainProject;

  integrations: { id: string; name: string; uri?: string }[];
  preconfiguredHosts?: string[];
  record?: DomainRecord | null;
  recordStatus: 'checking' | 'ready' | 'unavailable';
  refresh: () => void;
  change: <T = void>(action: string, body: unknown) => Promise<T>;
  bindDraft: (name: string, host: string) => Promise<void>;
  reserveDraft: (name: string, host: string, operation: 'start' | 'replace') => Promise<void>;
}) {
  const { formatDateTime, formatError, t } = useI18n();

  const draft = project.state === 'draft';
  const active = project.state === 'active';
  const paused = project.state === 'suspended';
  const retired = project.state === 'retired';
  const awaitingTxt = project.domain_live && project.domain_external && !project.domain_verified;
  const awaitingProbe = (draft || paused) && project.domain_live && project.domain_verified;
  const notificationList = integrations.length > 0 && (
    <div className="surface-inset">
      <strong style={{ fontSize: 'var(--text-sm)' }}>{t('integrationsToNotify')}</strong>
      <div className="tag-list">
        {integrations.map(integration => (
          <span className="tag" key={(integration.uri ? 'resource-' : 'client-') + integration.id}>
            {integration.name}
          </span>
        ))}
      </div>
    </div>
  );

  // Draft editing state (preserved across recent_login_required reauth)
  const [draftName, setDraftName] = useState(project.name);
  const [draftHost, setDraftHost] = useState(project.candidate_host ?? '');
  const [confirmBind, setConfirmBind] = useState(false);
  const [confirmResume, setConfirmResume] = useState(false);
  const [draftBusy, setDraftBusy] = useState<'bind' | 'save' | null>(null);
  const [domainError, setDomainError] = useState<unknown>();
  const [draftSaved, setDraftSaved] = useState(false);

  // A proposal accepted during direct bind can refresh while confirmation is pending.
  useEffect(() => {
    if (draft && draftBusy === 'bind') return;
    setDraftName(project.name);
    setDraftHost(project.candidate_host ?? '');
    setConfirmBind(false);
    setConfirmResume(false);
    setDraftSaved(false);
  }, [project.id, project.name, project.candidate_host, project.domain_revision, project.state]);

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
    setDomainError(undefined);
    setDraftSaved(false);
    try {
      await bindDraft(trimmedName, trimmedHost);
      setConfirmBind(false);
    } catch (err) {
      if (err instanceof ReauthCancelledError) return;
      setDomainError(err);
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
    setDomainError(undefined);
    setDraftSaved(false);
    try {
      await change('/domain/proposal', { name: trimmedName, host: trimmedHost });
      setDraftSaved(true);
    } catch (err) {
      if (err instanceof ReauthCancelledError) return;
      setDomainError(err);
    } finally {
      setDraftBusy(null);
    }
  }

  async function preserveDomainConflict(action: () => Promise<void>) {
    setDomainError(undefined);
    try {
      await action();
    } catch (err) {
      if (err instanceof ReauthCancelledError) return;
      // A refreshed reservation can replace the form that submitted it.
      if (!(err instanceof ApiError) || err.message !== 'domain_check_changed') throw err;
      setDomainError(err);
    }
  }

  const formatDeadline = (iso: string) =>
    formatDateTime(iso, {
      dateStyle: 'medium',
      timeStyle: 'short',
    });

  const renderTxtRecordBlock = () => (
    <>
      <p className="field-help">
        {t('publishThisRecordOrSendAllThreeFieldsToThe')}
      </p>
      {record ? (
        <div className="surface-inset">
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-label">{t('txtRecordName')}</span>
              <code className="kv-value">{record.name}</code>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('recordType')}</span>
              <code className="kv-value">{record.type}</code>
            </div>
          </div>
          <CopyValueField
            key={project.domain_revision}
            label={t('txtRecordValue')}
            value={record.value}
          />
        </div>
      ) : recordStatus === 'checking' ? (
        <div className="callout callout-info" role="status">
          <span className="spinner" aria-hidden="true" />
          <div className="callout-body">
            {t('checkingTheCurrentTXTRecord')}
          </div>
        </div>
      ) : recordStatus === 'unavailable' ? (
        <Callout tone="warning">
          {t('couldNotCheckTheCurrentTXTRecordRefreshDomainStatus')}
        </Callout>
      ) : (
        <Callout tone="warning">
          {t('theCurrentValueIsUnavailableReplaceTheTXTChallengeTo')}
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
                ? t('duration1StartSameDomainReview')
                : t('duration1ReserveDomainFor24Hours')}
            </div>
            {project.domain_deadline && project.domain_live && (
              <p className="field-help">
                {t('reserved')} <code>{project.host}</code> ·{' '}
                {t('checkExpires')}{' '}
                <time dateTime={project.domain_deadline}>{formatDeadline(project.domain_deadline)}</time>
              </p>
            )}
            {project.domain_deadline && !project.domain_live && (
              <Callout tone="warning">
                {t('thisCheckExpiredStartAnotherCheckToContinue')}
              </Callout>
            )}
            <div className="btn-group">
                {((!isPausedFlow && (trimmedHost || project.candidate_host) && (!project.domain_live || awaitingTxt)) ||
                  (isPausedFlow && (!project.domain_live || awaitingTxt))) && (
                  <Form
                    variant={step1Done ? 'secondary' : 'primary'}
                    size="sm"
                    className="form-inline-action"
                    submit={
                      awaitingTxt
                        ? t('replaceTXTChallenge')
                        : isPausedFlow
                          ? t('startSameDomainReview')
                          : t('reserveDomainFor24Hours')
                    }
                    action={() => preserveDomainConflict(startOrReplaceAction)}
                  />
                )}
                {!isPausedFlow && project.host && (
                  <Form
                    variant="ghost-danger"
                    size="sm"
                    className="form-inline-action"
                    submit={t('releaseDomainReservation')}
                    action={() => preserveDomainConflict(() =>
                      change('/domain/release', {
                        host: project.host,
                        revision: project.domain_revision,
                      })
                    )}
                  />
                )}
            </div>
          </div>
        </li>

        {/* Step 2: DNS TXT verification */}
        <li className={`step-item${step2Done ? ' is-done' : step2Active ? ' is-active' : ''}`}>
          <span className="step-num">
            {step2Done ? <Icon name="check" size={14} /> : '2'}
          </span>
          <div className="step-content">
            <div className="step-title">
              {t('duration2PublishAndVerifyDNSTXTRecord')}
            </div>
            {step2Done ? (
              <Callout tone="success" role="status">
                {t('domainOwnershipConfirmedCheckTheHTTPSRouteToContinue')}
              </Callout>
            ) : awaitingTxt ? (
              <>
                {renderTxtRecordBlock()}
                <Form
                    variant="primary"
                    size="sm"
                    submit={t('verifyDNSTXT')}
                  action={() => preserveDomainConflict(() => change('/domain/verify', {}))}
                />
              </>
            ) : (
              <p className="field-help">
                {t('availableOnceA24HourReservationIsActive')}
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
                ? t('duration3ConfirmPublicHTTPSProbeResume')
                : t('duration3ConfirmPublicHTTPSProbeActivate')}
            </div>
            {project.host && awaitingProbe ? (
              <>
                <p className="field-help">
                  {t('fromThePublicAccessPathConfirmATrustedCertificateAnd')}
                </p>
                <div>
                  <a
                    className="btn btn-secondary btn-sm"
                    href={`https://${project.host}/.well-known/signstead-domain-verify`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    <Icon name="external" size={15} />
                    {t('openHTTPSProbe')}
                  </a>
                </div>
                <Form
                  key={project.state + project.host + (project.domain_deadline ?? '')}
                  variant="primary"
                  submit={isPausedFlow ? t('confirmAndResume') : t('confirmAndActivate')}
                  action={fields => change(isPausedFlow ? '/domain/resume' : '/activate', fields)}
                >
                  <Field name="probe" label={t('probeResponse')} autocomplete="off" mono />
                </Form>
              </>
            ) : (
              <p className="field-help">
                {t('unlocksAfterDNSTXTOwnershipIsVerifiedOpenTheProbe')}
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
          <h2>{t('loginDomain')}</h2>
          <p className="card-description">
            {active
              ? t('membersSignInAtThisHTTPSAddressAndApplicationsDiscover')
              : paused
                ? t('signInOnThisLoginDomainIsPausedResumeWhen')
                : retired
                  ? t('thisProjectAndItsLoginDomainHaveBeenPermanentlyRetired')
                  : t('bindAnHTTPSDomainToActivateMemberSignInAnd')}
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={refresh}>
          <Icon name="refresh" size={15} />
          {t('refreshDomainStatus')}
        </button>
      </div>

      <div className="card-body">
        {Boolean(domainError) && <Callout tone="danger" role="alert">{formatError(domainError)}</Callout>}
        {/* ======================== DRAFT (INSTANCE ADMIN) ======================== */}
        {draft && (
          draftHasExternalCheck ? (
            <>
              <Callout
                tone="info"
                title={t('externalDomainCheckIsActive')}
              >
                <div className="form-stack" style={{ gap: '0.65rem' }}>
                  <span>
                    {t('theHostnameHostIsCurrentlyReservedForExternalDNSTXT', { host: project.host ?? '' })}
                  </span>
                  <div>
                    <Form
                      variant="secondary"
                      size="sm"
                      className="form-inline-action"
                      submit={t('releaseCheckSwitchToDirectBinding')}
                      action={() => preserveDomainConflict(() =>
                        change('/domain/release', {
                          host: project.host,
                          revision: project.domain_revision,
                        })
                      )}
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
                    {t('projectName')}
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
                  optional={false}
                />
              </div>

              <Callout
                tone="info"
                title={t('confirmYourHTTPSRoutingBeforeDirectActivation')}
              >
                {activeHostDisplay
                  ? t('asAnInstanceAdministratorManagingYourOwnDomainYouCan', { activeHostDisplay })
                  : t('enterTheLoginDomainAboveAsAnInstanceAdministratorManaging')}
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
                      ? t('iControlActiveHostDisplayAndConfirmItsHTTPSRoutingAndCertificate', { activeHostDisplay })
                      : t('iControlThisDomainAndConfirmItsHTTPSRoutingAnd')}
                  </span>
                </label>
              </div>

              {draftSaved && (
                <Callout tone="success" role="status">
                  {t('draftDetailsSaved')}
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
                    ? t('activating')
                    : t('confirmActivateDomain')}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={draftBusy !== null || !trimmedName}
                  onClick={() => void handleSaveDraftDetails()}
                >
                  {draftBusy === 'save'
                    ? t('saving')
                    : t('saveDraftDetails')}
                </button>
              </div>

              <details className="disclosure">
                <summary>
                  <span>
                    {t('domainManagedBySomeoneElseVerifyWithDNSTXTHTTPS')}
                  </span>
                  <Icon name="chevron-down" size={16} />
                </summary>
                <div className="disclosure-body">
                  <p className="card-description">
                    {t('useThisThreeStepWorkflowWhenAnExternalDNSOwner')}
                  </p>
                  {renderExternalStepper(false)}
                </div>
              </details>
            </>
          )
        )}

        {/* ======================== ACTIVE ======================== */}
        {active && (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('issuerURL2')}</span>
                <div className="kv-value mono">{project.issuer ?? `https://${project.host}`}</div>
              </div>
              <div className="kv-item">
                <span className="kv-label">{t('domainBinding')}</span>
                <div className="kv-value" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                  <StatusBadge tone="success">{t('active')}</StatusBadge>
                  <span aria-hidden="true">·</span>
                  <span className="tag">
                    {project.domain_operator_bound
                      ? t('operatorBound')
                      : t('verified')}
                  </span>
                </div>
              </div>
            </div>

            {project.issuer && (
              <CopyValueField
                label={t('oidcDiscoveryURL2')}
                value={`${project.issuer}/.well-known/openid-configuration`}
                help={t('pasteThisURLIntoYourApplicationOIDCConfigurationTheLogin')}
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
                  {t('openOIDCDiscovery')}
                </a>
              )}
            </div>
          </>
        )}

        {/* ======================== PAUSED ======================== */}
        {paused && (
          <>
            <Callout
              tone="warning"
              title={t('signInIsPausedForThisProject')}
            >
              {t('allSignsteadSessionsPendingMemberInvitationsAndProtocolTokensWere')}
            </Callout>

            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('loginDomain')}</span>
                <div className="kv-value mono">{project.host ?? '—'}</div>
              </div>
              {project.issuer && (
                <div className="kv-item">
                  <span className="kv-label">{t('issuerURL3')}</span>
                  <div className="kv-value mono">{project.issuer}</div>
                </div>
              )}
            </div>

            {notificationList}

            {pausedCanDirectResume && project.host && (
              <Form
                variant="primary"
                submitIcon="shield"
                disabled={!confirmResume}
                submit={t('confirmResumeDomain')}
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
                      {t('iConfirmHostStillPointsToThisSignsteadInstanceOver', { host: project.host ?? '' })}
                    </span>
                  </label>
                </div>
              </Form>
            )}

            {pausedRequiresExternalRecheck && renderExternalStepper(true)}
          </>
        )}

        {/* ======================== RETIRED ======================== */}
        {retired && (
          <>
            <Callout tone="warning" title={t('projectPermanentlyRetired')}>
              {t('retirementIsPermanentSignInIsPermanentlyDisabledAndThe')}
            </Callout>
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">{t('retiredLoginDomain')}</span>
                <div className="kv-value mono">{project.host ?? '—'}</div>
              </div>
              {project.issuer && (
                <div className="kv-item">
                  <span className="kv-label">{t('formerIssuer')}</span>
                  <div className="kv-value mono">{project.issuer}</div>
                </div>
              )}
            </div>
            {notificationList}
          </>
        )}
      </div>
    </section>
  );
}

export function SingleLoginDomainField({
  id = 'project-login-host',
  name = 'host',
  value,
  onChange,
  preconfiguredHosts,

  optional = true,
  readOnly = false,
  help,
}: {
  id?: string;
  name?: string;
  value: string;
  onChange: (host: string) => void;
  preconfiguredHosts: string[];

  optional?: boolean;
  readOnly?: boolean;
  help?: string;
}) {
  const { t } = useI18n();

  return (
    <div className="field field-full">
      <div className="field-label-row">
        <Label.Root className="field-label" htmlFor={id}>
          {t('loginDomain')}
        </Label.Root>
        {optional && <span className="field-optional">{t('optionalForDraft')}</span>}
      </div>
      <input
        id={id}
        name={name}
        className="input mono"
        placeholder="id.example.org"
        autoComplete="off"
        spellCheck={false}
        readOnly={readOnly}
        value={value}
        onChange={e => onChange(e.target.value)}
      />
      {!readOnly && preconfiguredHosts.length > 0 && (
        <div className="chip-row" aria-label={t('preConfiguredHosts')}>
          <span className="field-help">{t('preConfiguredSuggestions')}</span>
          {preconfiguredHosts.map(host => (
            <button
              key={host}
              type="button"
              className={`chip-btn${value.trim().toLowerCase() === host.toLowerCase() ? ' is-active' : ''}`}
              onClick={() => onChange(host)}
            >
              <Icon name="globe" size={13} />
              {host}
            </button>
          ))}
        </div>
      )}
      <p className="field-help">
        {help ??
          t('ensureDNSAndYourHTTPSIngressEGCaddyRoute')}
      </p>
    </div>
  );
}
