import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import * as Label from '@radix-ui/react-label';
import type { InitialSecurity, Security } from './account_security';
import { Monogram } from './consent-trust';
import { useI18n } from './i18n/context';
import { McpConnections, type McpConnection } from './mcp';
import {
  PersonalTokensSection, type IssuedPersonalToken, type MemberPersonalToken, type PersonalTokenResource,
} from './personal_tokens';
import { StepUpReauthDialog } from './reauth';
import { AccountAvatar, api, ApiError, Callout, EmptyState, Form, Icon, ReauthCancelledError, Topbar, useStepUpReauth } from './shared';

const base = '/api/project';
const AccountSecurity = lazy(() => import('./account_security'));

type Profile = { display_name: string | null; username: string | null; revision: string };
export type Account = {
  has_passkeys?: boolean;
  id: string;
  email: string;
  role: 'member' | 'admin';
  project: string;
  current_session_id: string;
  profile: Profile;
  apps: { id: string; name: string; launch_url: string; kind: 'website' | 'resource' }[];
  connections: McpConnection[];
  personal_token_resources?: PersonalTokenResource[];
  personal_tokens?: MemberPersonalToken[];
};

type MemberReadResult = 'ok' | 'account_changed' | 'unauthenticated' | 'refresh_failed' | 'stale';
type LatestMemberRead = { current: Promise<MemberReadResult> | MemberReadResult | undefined };

export function trackMemberRead(latest: LatestMemberRead, read: () => Promise<MemberReadResult | undefined>) {
  const currentRead = read().then(async (result): Promise<MemberReadResult> => {
    let successor = latest.current;
    while (successor && typeof successor !== 'string' && successor !== currentRead) {
      await successor;
      successor = latest.current;
    }
    if (successor === currentRead) {
      // Retain the outcome for an older request that finishes after this one.
      latest.current = result ?? 'stale';
      return latest.current;
    }
    return typeof successor === 'string' ? successor : 'stale';
  });
  latest.current = currentRead;
  return currentRead;
}

function safeHost(uri: string): string {
  try {
    return new URL(uri).host;
  } catch {
    return uri;
  }
}

export default function AccountPortal({ initialAccount, initialSecurity, project }: {
  initialAccount?: Promise<Account>;
  initialSecurity?: Promise<Security>;
  project: string;
}) {
  const { formatError, t } = useI18n();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>();
  const securityPage = Boolean(initialSecurity);
  const [initialCreateResourceId] = useState(() => initialAccount
    ? new URLSearchParams(location.search).get('create_token') ?? undefined : undefined);
  const createLinkHandled = useRef(false);

  useEffect(() => {
    if (initialCreateResourceId === undefined) return;
    const url = new URL(location.href);
    url.searchParams.delete('create_token');
    history.replaceState(history.state, '', url);
  }, [initialCreateResourceId]);

  const [member, setMember] = useState<Account>();
  const reauth = useStepUpReauth(member?.current_session_id);
  const memberRef = useRef(member);
  const [security, setSecurity] = useState<InitialSecurity>();
  const [accountChanged, setAccountChanged] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [profileChanged, setProfileChanged] = useState<unknown>();
  const [profileSaved, setProfileSaved] = useState<{ account: string; revision: string }>();
  const [profileDisplayName, setProfileDisplayName] = useState('');
  const [profileUsername, setProfileUsername] = useState('');
  const memberVersion = useRef(0);
  const latestMemberRead = useRef<LatestMemberRead['current']>(undefined);
  const disconnectLock = useRef(false);

  // Keep controlled profile inputs synced when account or server revision updates
  useEffect(() => {
    if (!member) return;
    setProfileDisplayName(member.profile.display_name ?? '');
    setProfileUsername(member.profile.username ?? '');
  }, [member?.id, member?.profile.revision]);

  function updateMember(snapshot: Account | undefined) {
    memberRef.current = snapshot;
    setMember(snapshot);
  }

  function redirectToLogin() {
    updateMember(undefined);
    try { sessionStorage.removeItem('signstead.project_admin.section'); } catch {}
    location.replace('/login');
  }

  async function readMember(expected?: string, request = api<Account>(base + '/account')) {
    const version = ++memberVersion.current;
    const result = await trackMemberRead(latestMemberRead, async () => {
      try {
        const snapshot = await request;
        if (version !== memberVersion.current) return;
        updateMember(snapshot);
        if (expected && snapshot.id !== expected) {
          setAccountChanged(true);
          return 'account_changed';
        }
        return 'ok';
      } catch (err) {
        if (version !== memberVersion.current) return;
        if (err instanceof ApiError && err.status === 401) {
          redirectToLogin();
          return 'unauthenticated';
        }
        setError(err);
        return 'refresh_failed';
      }
    });
    if (result !== 'unauthenticated' && expected && memberRef.current?.id !== expected) {
      return 'account_changed';
    }
    return result;
  }

  async function saveProfile(acc: Account) {
    setProfileChanged(undefined);
    setProfileSaved(undefined);
    try {
      const updated = await api<Profile>(base + '/profile', {
        display_name: profileDisplayName,
        username: profileUsername,
        account_id: acc.id,
        revision: acc.profile.revision,
      });
      setProfileSaved({ account: acc.id, revision: updated.revision });
    } catch (err) {
      if (
        !(err instanceof ApiError) ||
        !['profile_account_changed', 'profile_changed', 'authentication_required'].includes(err.message)
      ) {
        throw err;
      }
      setProfileChanged(err);
    }
    await readMember();
  }

  async function disconnectMember(acc: Account, connection: McpConnection) {
    if (disconnectLock.current) return;
    disconnectLock.current = true;
    setDisconnecting(true);
    setAccountChanged(false);
    setError(undefined);
    const version = ++memberVersion.current;
    try {
      const endpoint = connection.kind === 'website' ? '/authorization/disconnect' : '/mcp/connections';
      await reauth.withReauth(({ sessionId, isCurrent }) =>
        api(base + endpoint, { id: connection.id, account_id: acc.id }, {
          isCurrent, expectedStatus: 204, deliverySession: sessionId,
        }), {
        sessionId: acc.current_session_id,
        isValid: () => version === memberVersion.current,
      });
      if (version === memberVersion.current) await readMember(acc.id);
    } catch (err) {
      if (version !== memberVersion.current || err instanceof ReauthCancelledError) return;
      if (err instanceof ApiError && ['mcp_account_changed', 'authorization_account_changed'].includes(err.message)) {
        setAccountChanged(true);
        updateMember(undefined);
        await readMember(acc.id);
      } else if (err instanceof ApiError && err.status === 409 && err.message === 'security_session_changed') {
        await readMember(acc.id);
        throw err;
      } else if (err instanceof ApiError && err.status === 401) {
        redirectToLogin();
      } else {
        throw err;
      }
    } finally {
      disconnectLock.current = false;
      setDisconnecting(false);
    }
  }

  async function mutatePersonalToken<T>(acc: Account, endpoint: string, body: object, expectedStatus: number, isStillOpen?: () => boolean) {
    setAccountChanged(false);
    const isCurrentAccount = () => memberRef.current?.id === acc.id &&
      memberRef.current?.current_session_id === acc.current_session_id;
    try {
      const result = await reauth.withReauth(async ({ sessionId, isCurrent }) => {
        const response = await api<T>(base + endpoint, { ...body, account_id: acc.id }, {
          isCurrent, expectedStatus, deliverySession: sessionId,
        });
        if (!isCurrent()) throw new ReauthCancelledError();
        return response;
      }, { sessionId: acc.current_session_id, isValid: () => isCurrentAccount() && (isStillOpen?.() ?? true) });
      const refreshed = await readMember(acc.id);
      if (refreshed === 'unauthenticated' || refreshed === 'account_changed' || !isCurrentAccount()) {
        throw new ReauthCancelledError();
      }
      return result;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        redirectToLogin();
        throw new ReauthCancelledError();
      }
      if (err instanceof ApiError &&
          ['mcp_account_changed', 'passkey_account_changed', 'authorization_account_changed'].includes(err.message)) {
        if (isCurrentAccount()) {
          setAccountChanged(true);
          updateMember(undefined);
          await readMember(acc.id);
        }
        throw new ReauthCancelledError();
      }
      if (err instanceof ApiError && err.status === 409 && isCurrentAccount()) {
        if (err.message === 'security_session_changed') {
          await readMember(acc.id);
        } else if (['personal_tokens_disabled', 'personal_token_disclosure_changed'].includes(err.message)) {
          await readMember(acc.id);
        }
      }
      throw err;
    }
  }

  async function revokePersonalToken(acc: Account, id: string) {
    try {
      await mutatePersonalToken<void>(acc, '/personal-tokens/revoke', { id }, 204);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) throw err;
    }
  }

  async function handleSignOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await api(base + '/logout', {});
      try { sessionStorage.removeItem('signstead.project_admin.section'); } catch {}
      location.assign('/login');
    } catch (err) {
      setError(err);
      setSigningOut(false);
    }
  }

  useEffect(() => {
    let current = true;
    void (async () => {
      if (initialAccount) await readMember(undefined, initialAccount);
      if (initialSecurity) {
        try {
          const snapshot = await initialSecurity;
          if (current) setSecurity({ snapshot });
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) throw err;
          const account = await api<Account>(base + '/account');
          if (current) {
            updateMember(account);
            setSecurity({ error: err });
          }
        }
      }
      if (current) setReady(true);
    })().catch(err => {
      if (!current) return;
      if (err instanceof ApiError && err.status === 401) redirectToLogin();
      else setError(err);
    });
    return () => {
      current = false;
      memberVersion.current++;
    };
  }, [initialAccount, initialSecurity]);

  const projectName = member?.project || project;
  const missingCreateTokenResource = initialCreateResourceId !== undefined &&
    !member?.personal_token_resources?.some(resource => resource.id === initialCreateResourceId);
  const role = security && 'snapshot' in security ? security.snapshot.role : member?.role;
  const isAdmin = role === 'admin';
  const fromAdmin = isAdmin && new URLSearchParams(location.search).get('from') === 'admin';
  return (
    <>
      <Topbar projectName={projectName || undefined} rightSlot={isAdmin && (
        <a className="btn btn-primary btn-sm" href="/admin">{t('manageProject')}</a>
      )} />
      <main className={securityPage ? 'portal-stage' : 'portal-stage portal-account'}>
        {Boolean(error) && (
          <Callout tone="danger" role="alert">
            {formatError(error)}
          </Callout>
        )}

        {!ready && !error && (
          <div className="callout callout-info" role="status">
            <span className="spinner" aria-hidden="true" />
            <div className="callout-body">{t('loading')}</div>
          </div>
        )}

        {security && securityPage && (
          <>
            <div>
              <a href={fromAdmin ? '/admin' : '/account'} className="btn btn-ghost btn-sm">
                ← {t(fromAdmin ? 'manageProject' : 'backToYourAccount')}
              </a>
            </div>
            <Suspense fallback={<Callout tone="info" role="status">{t('loading')}</Callout>}>
              <AccountSecurity base={base} initial={security} />
            </Suspense>
          </>
        )}

        {member && !securityPage && (
          <>
            {/* 1. Member Identity Header */}
            <MemberIdentityHeader
              email={member.email}
              displayName={member.profile.display_name}
              username={member.profile.username}
              securityHref="/account/security"
              onSignOut={() => void handleSignOut()}
              signingOut={signingOut}
            />

            {/* 2. Your Applications */}
            <section className="card">
              <div className="card-header">
                <div className="card-header-copy">
                  <h2>{t('yourApplications')}</h2>
                  <p className="card-description">
                    {t('launchApplicationsAssignedToYourAccount')}
                  </p>
                </div>
              </div>
              <div className="card-body">
                {member.apps.length > 0 ? (
                  <div className="app-grid">
                    {member.apps.map(app => (
                      <a className="app-tile" key={app.kind + app.id} href={app.launch_url}>
                        <Monogram name={app.name} />
                        <div className="app-tile-copy">
                          <strong>
                            {app.name}
                          </strong>
                          <span className="field-help mono truncate">
                            {safeHost(app.launch_url)}
                          </span>
                        </div>
                        <Icon name="external" size={16} />
                      </a>
                    ))}
                  </div>
                ) : (
                  <EmptyState
                    icon="apps"
                    title={t('noApplicationShortcutsAvailable')}
                  />
                )}
              </div>
            </section>

            {/* 3. Optional Profile Card */}
            <section className="card">
              <div className="card-header">
                <div className="card-header-copy">
                  <h2>{t('profile')}</h2>
                  <p className="card-description">
                    {t('sharedProfileInformation')}
                  </p>
                </div>
              </div>
              <div className="card-body">
                {Boolean(profileChanged) && (
                  <Callout tone="danger" role="alert">
                    {formatError(profileChanged)}
                  </Callout>
                )}

                {profileSaved?.account === member.id &&
                  profileSaved.revision === member.profile.revision && (
                    <Callout tone="success" role="status">
                      {t('profileSaved')}
                    </Callout>
                  )}

                <Form
                  key={member.id + '/' + member.profile.revision}
                  submit={t('saveProfile')}
                  action={() => saveProfile(member)}
                >
                  <MemberProfileFields
                    displayName={profileDisplayName}
                    username={profileUsername}
                    onDisplayNameChange={setProfileDisplayName}
                    onUsernameChange={setProfileUsername}
                  />
                </Form>
              </div>
            </section>

            {accountChanged && (
              <Callout tone="warning" role="status">
                {t('error.authorization_account_changed')}
              </Callout>
            )}
            {member.connections.length > 0 && (
              <McpConnections
                key={member.id}
                connections={member.connections}
                disabled={disconnecting}
                disconnect={connection => disconnectMember(member, connection)}
              />
            )}
            {(missingCreateTokenResource || initialCreateResourceId !== undefined || (member.personal_token_resources?.length ?? 0) > 0 || (member.personal_tokens?.length ?? 0) > 0) && (
              <PersonalTokensSection key={`${member.id}/${member.current_session_id}`} email={member.email}
                initialCreateResourceId={initialCreateResourceId} createLinkHandled={createLinkHandled}
                resources={member.personal_token_resources ?? []} tokens={member.personal_tokens ?? []}
                createToken={(request, isStillOpen) =>
                  mutatePersonalToken<IssuedPersonalToken>(member, '/personal-tokens', request, 200, isStillOpen)}
                revokeToken={id => revokePersonalToken(member, id)} />
            )}
          </>
        )}
        {!securityPage && reauth.open &&
          <StepUpReauthDialog key={reauth.generation} open={reauth.open} hasPasskeys={member?.has_passkeys} base={base} sessionId={reauth.sessionId}
            canSubmit={() => reauth.isActive(reauth.generation)}
            onDone={() => reauth.complete(reauth.generation)} onCancel={() => reauth.cancel(reauth.generation)} />}
      </main>
    </>
  );
}

function MemberIdentityHeader({
  email,
  displayName,
  username,

  securityHref,
  onSignOut,
  signingOut = false,
}: {
  email: string;
  displayName?: string | null;
  username?: string | null;

  securityHref: string;
  onSignOut: () => void;
  signingOut?: boolean;
}) {
  const { t } = useI18n();

  const cleanName = displayName?.trim() || null;
  const cleanUser = username?.trim() || null;
  const domainStart = Math.max(0, email.lastIndexOf('@'));

  return (
    <section className="card portal-identity">
      <div className="card-body portal-identity-body">
        <div className="portal-identity-main">
          <AccountAvatar displayName={cleanName} large />
          <div>
            <h1>
              {cleanName ?? <>{email.slice(0, domainStart)}<wbr />{email.slice(domainStart)}</>}
            </h1>
            <div className="item-row-meta">
              {cleanName ? <span>{email}</span> : <span>{t('displayNameNotSet')}</span>}
              <span>·</span>
              {cleanUser ? <code>@{cleanUser}</code> : <span>{t('usernameNotSet')}</span>}
            </div>
          </div>
        </div>
        <div className="btn-group">
          <a className="btn btn-secondary" href={securityHref}>
            <Icon name="shield" size={16} />
            {t('accountSecurity')}
          </a>
          <button type="button" className="btn btn-ghost" disabled={signingOut} onClick={onSignOut}>
            <Icon name="logout" size={16} />
            {signingOut ? t('working') : t('signOut')}
          </button>
        </div>
      </div>
    </section>
  );
}

function MemberProfileFields({
  displayName,
  username,

  onDisplayNameChange,
  onUsernameChange,
}: {
  displayName: string;
  username: string;

  onDisplayNameChange: (val: string) => void;
  onUsernameChange: (val: string) => void;
}) {
  const { t } = useI18n();

  const dnUnset = !displayName.trim();
  const unUnset = !username.trim();
  return (
    <div className="form-grid-2">
      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-display-name">
            {t('displayName')}
          </Label.Root>
          <span className="field-optional">
            {dnUnset ? t('optionalNotSet') : t('optional')}
          </span>
        </div>
        <input
          id="profile-display-name"
          name="display_name"
          className="input"
          maxLength={100}
          value={displayName}
          placeholder={t('leaveBlankIfNotNeeded')}
          onChange={e => onDisplayNameChange(e.target.value)}
        />
        <p className="field-help">
          {t('upTo100CharactersClearAndSaveToUnset')}
        </p>
      </div>

      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-username">
            {t('username')}
          </Label.Root>
          <span className="field-optional">
            {unUnset ? t('optionalNotSet') : t('optional')}
          </span>
        </div>
        <input
          id="profile-username"
          name="username"
          className="input mono"
          maxLength={48}
          value={username}
          placeholder={t('leaveBlankIfNotNeeded')}
          onChange={e => onUsernameChange(e.target.value)}
        />
        <p className="field-help">
          {t('whenSet348LettersNumbersPeriodsUnderscoresOrHyphens')}
        </p>
      </div>
    </div>
  );
}
