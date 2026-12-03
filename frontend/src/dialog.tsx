import * as Dialog from '@radix-ui/react-dialog';
import { useRef, type ReactNode, type RefObject } from 'react';
import { useI18n } from './i18n/context';
import { Icon } from './shared';

export function ModalDialog({
  open,
  onClose,
  title,
  description,
  locked = false,
  wide = false,
  elevated = false,
  narrow = false,
  initialFocusRef,

  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  locked?: boolean;
  wide?: boolean;
  elevated?: boolean;
  narrow?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;

  footer?: ReactNode;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const wasOpen = useRef(false);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  if (open && !wasOpen.current && typeof document !== 'undefined') {
    returnFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  wasOpen.current = open;
  return (
    <Dialog.Root
      open={open}
      onOpenChange={next => {
        if (!next && !locked) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className={elevated ? 'dialog-overlay dialog-overlay-elevated' : 'dialog-overlay'} />
        <Dialog.Content
          className={['dialog-content', wide && 'dialog-content-wide', narrow && 'dialog-content-narrow',
            elevated && 'dialog-content-elevated'].filter(Boolean).join(' ')}
          onOpenAutoFocus={event => {
            if (!initialFocusRef?.current) return;
            event.preventDefault();
            initialFocusRef.current.focus();
          }}
          onCloseAutoFocus={event => {
            if (document.activeElement?.closest('.dialog-content-elevated')) {
              event.preventDefault();
              return;
            }
            const target = returnFocusRef.current;
            if (!target?.isConnected) {
              // A delivery dialog can be removed as the elevated dialog opens.
              const parent = Array.from(document.querySelectorAll<HTMLElement>('.dialog-content')).at(-1);
              if (parent) {
                event.preventDefault();
                parent.focus();
              }
              return;
            }
            event.preventDefault();
            if ('disabled' in target && target.disabled) {
              requestAnimationFrame(() => {
                if (document.activeElement?.closest('.dialog-content-elevated')) return;
                if (target.isConnected && !('disabled' in target && target.disabled)) target.focus();
                else target.closest<HTMLElement>('[role="dialog"]')?.focus();
              });
            } else target.focus();
          }}
          {...(description ? {} : { 'aria-describedby': undefined })}
          onEscapeKeyDown={locked ? e => e.preventDefault() : undefined}
          onPointerDownOutside={locked ? e => e.preventDefault() : undefined}
          onInteractOutside={locked ? e => e.preventDefault() : undefined}
        >
          <div className="dialog-header">
            <div className="card-header-copy">
              <Dialog.Title className="dialog-title">{title}</Dialog.Title>
              {description && <Dialog.Description className="card-description">{description}</Dialog.Description>}
            </div>
            {!locked && (
              <Dialog.Close asChild>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon btn-sm"
                  aria-label={t('close')}
                >
                  <Icon name="x" size={18} />
                </button>
              </Dialog.Close>
            )}
          </div>
          <div className="dialog-body">{children}</div>
          {footer && <div className="dialog-footer">{footer}</div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Delivery({
  title,
  description,
  children,
  close,
  closeLabel,
  primaryClose = false,
}: {
  title: string;
  description?: string;
  children: ReactNode;
  close: () => void;
  closeLabel: string;
  primaryClose?: boolean;
}) {
  return (
    <ModalDialog
      open
      locked
      onClose={close}
      title={title}
      description={description}
      footer={
        <button
          type="button"
          className={primaryClose ? 'btn btn-primary' : 'btn btn-secondary'}
          onClick={close}
        >
          {closeLabel}
        </button>
      }
    >
      <div className="form-stack reviewed-delivery">{children}</div>
    </ModalDialog>
  );
}
