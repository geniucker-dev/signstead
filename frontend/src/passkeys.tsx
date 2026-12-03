import { useI18n } from './i18n/context';
import { useState } from 'react';
import {
  api,
  ApiError,
  Field,
  Form,
  Icon,
} from './shared';

export type Challenge<T> = { id: string; publicKey: T };
export type SessionContext = { account_id: string; current_session_id: string };

export function hasPasskeySupport() {
  return (
    window.isSecureContext &&
    typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.prototype.toJSON === 'function' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
  );
}

export async function credential(action: () => Promise<Credential | null>) {
  try {
    const result = await action();
    if (result instanceof PublicKeyCredential) return result.toJSON();
  } catch (error) {
    if (!(error instanceof DOMException)) throw error;
    if (error.name === 'InvalidStateError') throw new ApiError(400, 'passkey_duplicate');
  }
  throw new ApiError(400, 'passkey_cancelled');
}

export async function assertKey(
  base: string,
  {
    email,
    reauthenticate = false,
    context,
    before,
    websiteTransaction,
    canSubmit,
  }: {
    email?: string;
    reauthenticate?: boolean;
    context?: Partial<SessionContext>;
    before?: () => Promise<unknown>;
    websiteTransaction?: string;
    canSubmit?: () => boolean;
  } = {},
) {
  const request = await api<Challenge<PublicKeyCredentialRequestOptionsJSON>>(
    base + '/passkeys/assert/start',
    { email, reauthenticate, ...context },
    canSubmit ? { isCurrent: canSubmit } : undefined,
  );
  await before?.();
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
  const assertion = await credential(() => navigator.credentials.get({ publicKey }));
  return api<{ review: string } | undefined>(base + '/passkeys/assert/finish', {
    id: request.id,
    credential: assertion,
    ...context,
    website_transaction: websiteTransaction,
  }, reauthenticate ? { ...(canSubmit ? { isCurrent: canSubmit } : {}), expectedStatus: 204 } : undefined);
}

export function PasskeyLogin({
  base,

  done,
  disabled = false,
  canSubmit,
  websiteTransaction,
}: {
  base: string;

  done: (result?: { review: string }) => void | Promise<void>;
  disabled?: boolean;
  canSubmit?: () => boolean;
  websiteTransaction?: string;
}) {
  const { t } = useI18n();

  const [withEmail, setWithEmail] = useState(false);

  if (!hasPasskeySupport()) return null;

  return (
    <div className="btn-stack">
      <Form
        variant="secondary"
        fullWidth
        submitIcon="passkey"
        disabled={disabled}
        submit={t('signInWithAPasskey')}
        action={async () => {
          if (canSubmit && !canSubmit()) return;
          await done(await assertKey(base, { websiteTransaction, canSubmit }));
        }}
      />

      <button
        type="button"
        className="quiet-disclosure-btn"
        disabled={disabled}
        aria-expanded={withEmail}
        onClick={() => setWithEmail(v => !v)}
      >
        <Icon name={withEmail ? 'chevron-down' : 'chevron-right'} size={15} />
        {t('useEmailWithAPasskey')}
      </button>

      {withEmail && (
        <div className="surface-inset">
          <p className="field-help">
            {t('useThisIfYourSecurityKeyOrBrowserRequiresYour')}
          </p>
          <Form
            variant="secondary"
            fullWidth
            submitIcon="passkey"
            disabled={disabled}
            submit={t('continueWithPasskey')}
            action={async fields => {
              if (canSubmit && !canSubmit()) return;
              await done(
                await assertKey(base, {
                  email: fields['passkey-email'],
                  websiteTransaction,
                  canSubmit,
                }),
              );
            }}
          >
            <Field
              name="passkey-email"
              type="email"
              label={t('passkeyEmail')}
              autocomplete="username"
              placeholder="alex@example.org"
            />
          </Form>
        </div>
      )}
    </div>
  );
}

export function ConfirmPasskey({
  base,
  sessionId,
  canSubmit,

  done,
  fullWidth = false,
  size = 'md',
}: {
  base: string;
  sessionId?: string;
  canSubmit?: () => boolean;

  done: () => void | Promise<void>;
  fullWidth?: boolean;
  size?: 'md' | 'sm';
}) {
  const { t } = useI18n();
  if (!hasPasskeySupport()) return null;
  return (
    <Form
      variant="secondary"
      size={size}
      fullWidth={fullWidth}
      submitIcon="passkey"
      submit={t('confirmWithAPasskey')}
      action={async () => {
        await assertKey(base, { reauthenticate: true, context: sessionId ? { current_session_id: sessionId } : undefined, canSubmit });
        if (canSubmit && !canSubmit()) return;
        await done();
      }}
    />
  );
}
