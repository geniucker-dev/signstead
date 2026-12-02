import * as Dialog from '@radix-ui/react-dialog';
import type { ReactNode } from 'react';
import { useI18n } from './i18n/context';
import { Icon } from './shared';

export function ModalDialog({
  open,
  onClose,
  title,
  description,
  locked = false,
  wide = false,

  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  locked?: boolean;
  wide?: boolean;

  footer?: ReactNode;
  children: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <Dialog.Root
      open={open}
      onOpenChange={next => {
        if (!next && !locked) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content
          className={wide ? 'dialog-content dialog-content-wide' : 'dialog-content'}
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
