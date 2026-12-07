import * as Label from '@radix-ui/react-label';
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode, type Ref } from 'react';
import { ReauthCancelledError } from './api';
import { Callout } from './chrome';
import { useI18n } from './i18n/context';
import { Icon, type IconName } from './icons';

export function Field({
  id,
  name,
  label,
  type = 'text',
  autocomplete,
  minLength,
  maxLength,
  initial,
  value,
  onChange,
  onFocus,
  required = true,
  placeholder,
  help,
  readOnly,
  full = true,
  mono = false,
  optionalLabel,
}: {
  id?: string;
  name: string;
  label: string;
  type?: string;
  autocomplete?: string;
  minLength?: number;
  maxLength?: number;
  initial?: string;
  value?: string;
  onChange?: (value: string) => void;
  onFocus?: () => void;
  required?: boolean;
  placeholder?: string;
  help?: string;
  readOnly?: boolean;
  full?: boolean;
  mono?: boolean;
  optionalLabel?: string;
}) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      <div className="field-label-row">
        <Label.Root className="field-label" htmlFor={fieldId}>{label}</Label.Root>
        {optionalLabel && <span className="field-optional">{optionalLabel}</span>}
      </div>
      <input
        id={fieldId}
        name={name}
        className={`input${mono ? ' mono' : ''}`}
        type={type}
        required={required}
        autoComplete={autocomplete}
        minLength={minLength}
        maxLength={maxLength}
        defaultValue={initial}
        value={value}
        onChange={onChange && (event => onChange(event.target.value))}
        onFocus={onFocus}
        placeholder={placeholder}
        readOnly={readOnly}
        aria-describedby={help ? `${fieldId}-help` : undefined}
      />
      {help && <p id={`${fieldId}-help`} className="field-help">{help}</p>}
    </div>
  );
}

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost-danger' | 'ghost';

export function Form({
  children,
  action,

  submit,
  secondary = false,
  variant,
  size = 'md',
  fullWidth = false,
  disabled = false,
  className,
  submitIcon,
  extraActions,
  formId,
  hideSubmit = false,
  submitLabel,
}: {
  children?: ReactNode;
  action: (fields: Record<string, string>) => Promise<void>;

  submit: string;
  secondary?: boolean;
  variant?: ButtonVariant;
  size?: 'md' | 'sm';
  fullWidth?: boolean;
  disabled?: boolean;
  className?: string;
  submitIcon?: IconName;
  extraActions?: ReactNode;
  formId?: string;
  hideSubmit?: boolean;
  submitLabel?: string;
}) {
  const { formatError, t } = useI18n();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();

  async function sendForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || disabled) return;
    setPending(true);
    setError(undefined);
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const fields = Object.fromEntries(new FormData(event.currentTarget, submitter)) as Record<string, string>;
    try {
      await action(fields);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) setError(err);
    } finally {
      setPending(false);
    }
  }

  const resolvedVariant: ButtonVariant = variant ?? (secondary ? 'secondary' : 'primary');
  const btnClass = [
    'btn',
    `btn-${resolvedVariant}`,
    size === 'sm' ? 'btn-sm' : '',
    fullWidth ? 'btn-full' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <form id={formId} className={className ?? 'form-stack'} onSubmit={sendForm}>
      {children}
      {Boolean(error) && (
        <Callout tone="danger" role="alert">
          {formatError(error)}
        </Callout>
      )}
      {!hideSubmit && (
        extraActions ? (
          <div className="btn-group">
            <button type="submit" className={btnClass} aria-label={submitLabel} title={submitLabel} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (t('working')) : submit}
            </button>
            {extraActions}
          </div>
        ) : (
          <div>
            <button type="submit" className={btnClass} aria-label={submitLabel} title={submitLabel} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (t('working')) : submit}
            </button>
          </div>
        )
      )}
    </form>
  );
}

export function SelectField({
  id,
  name,
  label,
  ariaLabel,
  value,
  defaultValue,
  onChange,
  disabled,
  required,
  compact,
  help,
  full = true,
  children,
}: {
  id?: string;
  name?: string;
  label?: string;
  ariaLabel?: string;
  value?: string;
  defaultValue?: string;
  onChange?: (value: string) => void;
  disabled?: boolean;
  required?: boolean;
  compact?: boolean;
  help?: string;
  full?: boolean;
  children: ReactNode;
}) {
  const fallbackId = useId();
  const fieldId = id ?? fallbackId;
  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      {label && (
        <Label.Root className="field-label" htmlFor={fieldId}>
          {label}
        </Label.Root>
      )}
      <div className="select-wrap">
        <select
          id={fieldId}
          name={name}
          aria-label={!label ? ariaLabel : undefined}
          className={`select-control${compact ? ' select-control-sm' : ''}`}
          value={value}
          defaultValue={defaultValue}
          disabled={disabled}
          required={required}
          onChange={e => onChange?.(e.target.value)}
        >
          {children}
        </select>
        <Icon name="chevron-down" size={16} className="select-chevron" />
      </div>
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}

export function nextSegmentIndex(key: string, index: number, count: number) {
  if (count === 0) return;
  switch (key) {
    case 'ArrowRight':
    case 'ArrowDown':
      return (index + 1) % count;
    case 'ArrowLeft':
    case 'ArrowUp':
      return (index - 1 + count) % count;
    case 'Home':
      return 0;
    case 'End':
      return count - 1;
  }
}

export function SegmentedControl<T extends string>({
  name,
  label,
  value,
  options,
  onChange,
}: {
  name?: string;
  label: string;
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  const buttonRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const activeIndex = options.findIndex(option => option.value === value);
  const tabIndex = activeIndex === -1 ? 0 : activeIndex;
  return (
    <div className="field field-full">
      <span className="field-label">{label}</span>
      {name && <input type="hidden" name={name} value={value} />}
      <div className="segmented" role="radiogroup" aria-label={label}>
        {options.map((option, index) => (
          <button
            key={option.value}
            type="button"
            role="radio"
            ref={button => { buttonRefs.current[index] = button; }}
            tabIndex={index === tabIndex ? 0 : -1}
            aria-checked={value === option.value}
            className="segmented-item"
            onClick={() => onChange(option.value)}
            onKeyDown={event => {
              const next = nextSegmentIndex(event.key, index, options.length);
              if (next === undefined) return;
              event.preventDefault();
              onChange(options[next].value);
              buttonRefs.current[next]?.focus();
            }}
          >
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export function PasswordField({
  inputRef,
  id,
  name,
  label,
  value,
  onChange,
  autoComplete,
  minLength,
  maxLength = 1024,
  required = true,
  placeholder,
  error,
  showMinLengthHint,

  full = true,
}: {
  inputRef?: Ref<HTMLInputElement>;
  id?: string;
  name: string;
  label: string;
  value?: string;
  onChange?: (val: string) => void;
  autoComplete: 'current-password' | 'new-password';
  minLength?: number;
  maxLength?: number;
  required?: boolean;
  placeholder?: string;
  error?: string;
  showMinLengthHint?: boolean;

  full?: boolean;
}) {
  const { t } = useI18n();
  const [visible, setVisible] = useState(false);
  const [uncontrolledLen, setUncontrolledLen] = useState(0);
  const autoId = useId();
  const inputId = id ?? autoId;
  const errId = `${inputId}-error`;
  const effectiveLen = typeof value === 'string' ? value.length : uncontrolledLen;
  const metMin = Boolean(minLength && effectiveLen >= minLength);

  return (
    <div className={`field${full ? ' field-full' : ''}`}>
      <Label.Root className="field-label" htmlFor={inputId}>
        {label}
      </Label.Root>
      <div className="input-action-wrap">
        <input
          ref={inputRef}
          id={inputId}
          name={name}
          className="input"
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={e => {
            if (onChange) onChange(e.target.value);
            else setUncontrolledLen(e.target.value.length);
          }}
          autoComplete={autoComplete}
          minLength={minLength}
          maxLength={maxLength}
          required={required}
          placeholder={placeholder}
          aria-invalid={Boolean(error) || undefined}
          aria-describedby={error ? errId : undefined}
        />
        <button
          type="button"
          className="input-inline-btn"
          aria-label={visible ? (t('hidePassword')) : (t('showPassword'))}
          onClick={() => setVisible(v => !v)}
        >
          <Icon name={visible ? 'eye-off' : 'eye'} size={17} />
        </button>
      </div>
      {showMinLengthHint && minLength && (
        <div className="pw-rules">
          <span className={`pw-rule${metMin ? ' is-met' : ''}`}>
            {metMin ? (
              <Icon name="check" size={14} />
            ) : (
              <span className="pw-rule-dot" aria-hidden="true" />
            )}
            {t('atLeastMinLengthCharacters', { minLength })}
          </span>
        </div>
      )}
      {error && (
        <p id={errId} className="field-error" role="alert">
          <Icon name="alert" size={14} />
          {error}
        </p>
      )}
    </div>
  );
}

type CopyStatus = 'idle' | 'copied' | 'manual';

export function createCopyValueStatus(
  setStatus: (status: CopyStatus) => void,
  schedule: typeof setTimeout = setTimeout,
) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let generation = 0;

  function cancel() {
    generation++;
    clearTimeout(timer);
  }

  return {
    cancel,
    reset() {
      cancel();
      setStatus('idle');
    },
    async copy(write: () => Promise<void>) {
      cancel();
      const request = generation;
      try {
        await write();
      } catch {
        if (request === generation) setStatus('manual');
        return;
      }
      if (request !== generation) return;
      setStatus('copied');
      timer = schedule(() => {
        if (request === generation) setStatus('idle');
      }, 2000);
    },
  };
}

export function CopyValueField({
  label,
  value,

  help,
}: {
  label: string;
  value: string;

  help?: string;
}) {
  const { t } = useI18n();
  const [status, setStatus] = useState<CopyStatus>('idle');
  const [copyStatus] = useState(() => createCopyValueStatus(setStatus));
  const id = useId();
  useEffect(() => {
    copyStatus.reset();
    return copyStatus.cancel;
  }, [value, copyStatus]);
  return (
    <div className="field field-full copy-field">
      <Label.Root className="field-label" htmlFor={id}>
        {label}
      </Label.Root>
      <div className="copy-row">
        <input
          id={id}
          className="input mono"
          readOnly
          value={value}
          aria-label={label}
          onFocus={e => e.target.select()}
        />
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => void copyStatus.copy(() => navigator.clipboard.writeText(value))}
        >
          <Icon name={status === 'copied' ? 'check' : 'copy'} size={15} />
          {status === 'copied' ? (t('copied')) : (t('copy'))}
        </button>
      </div>
      {status !== 'idle' && (
        <p className="field-help" role="status">
          {status === 'copied'
            ? (t('copiedToClipboard'))
            : (t('copyTheValueManually'))}
        </p>
      )}
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}
