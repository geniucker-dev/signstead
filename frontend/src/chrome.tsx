import type { ReactNode } from 'react';
import { useI18n } from './i18n/context';
import { LanguageMenu } from './i18n/LanguageMenu';
import { Icon, type IconName } from './icons';

export function BrandMark({ projectName, href }: { projectName?: string; href?: string }) {
  const inner = (
    <>
      <span className="brand-mark">
        <Icon name="logo" size={18} />
      </span>
      <span>Signstead</span>
    </>
  );
  return (
    <div className="brand-scope">
      {href ? <a className="brand" href={href}>{inner}</a> : <span className="brand">{inner}</span>}
      {projectName && (
        <>
          <span className="brand-divider" aria-hidden="true">/</span>
          <span className="brand-project-name">{projectName}</span>
        </>
      )}
    </div>
  );
}

export function initialsFromDisplayName(displayName?: string | null): string | null {
  const trimmed = displayName?.trim();
  if (!trimmed) return null;
  const parts = trimmed.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (Array.from(parts[0])[0] + Array.from(parts[1])[0]).toUpperCase();
  return Array.from(trimmed).slice(0, 2).join('').toUpperCase();
}

export function AccountAvatar({
  displayName,
  large = false,
}: {
  displayName?: string | null;
  large?: boolean;
}) {
  const initials = initialsFromDisplayName(displayName);
  return (
    <span className={`avatar-dot${large ? ' avatar-lg' : ''}`} aria-hidden="true">
      {initials ?? <Icon name="user" size={large ? 20 : 14} />}
    </span>
  );
}

export function Topbar({
  projectName,
  homeHref,
  email,
  displayName,
  securityHref,
  onToggleMobileMenu,
  mobileMenuOpen,
  rightSlot,
  auth = false,
}: {
  projectName?: string;
  homeHref?: string;
  email?: string;
  displayName?: string | null;
  securityHref?: string;
  onToggleMobileMenu?: () => void;
  mobileMenuOpen?: boolean;
  rightSlot?: ReactNode;
  auth?: boolean;
}) {
  const { t } = useI18n();
  return (
    <header className={auth ? 'topbar topbar-auth' : 'topbar'}>
      <div className="topbar-left">
        {onToggleMobileMenu && (
          <button
            type="button"
            className="btn btn-ghost btn-icon btn-sm mobile-menu-btn"
            aria-label={
              mobileMenuOpen
                ? (t('closeNavigation'))
                : (t('openNavigation'))
            }
            aria-expanded={mobileMenuOpen}
            onClick={onToggleMobileMenu}
          >
            <Icon name={mobileMenuOpen ? 'x' : 'menu'} size={18} />
          </button>
        )}
        <BrandMark projectName={projectName} href={homeHref} />
      </div>
      <div className="topbar-right">
        {email &&
          (securityHref ? (
            <a className="account-pill" href={securityHref} title={email}>
              <AccountAvatar displayName={displayName} />
              <span className="account-pill-email truncate">{email}</span>
            </a>
          ) : (
            <span className="account-pill" title={email}>
              <AccountAvatar displayName={displayName} />
              <span className="account-pill-email truncate">{email}</span>
            </span>
          ))}
        <LanguageMenu />
        {rightSlot}
      </div>
    </header>
  );
}

/* ==========================================================================
   3. Status Badge, Callout & Empty State
   ========================================================================== */
export type BadgeTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export function StatusBadge({
  tone,
  children,
}: {
  tone: BadgeTone;
  children: ReactNode;
}) {
  return (
    <span className={`badge badge-${tone}`}>
      <span className="badge-dot" aria-hidden="true" />
      {children}
    </span>
  );
}

export function Callout({
  tone = 'info',
  title,
  children,
  role,
}: {
  tone?: 'info' | 'success' | 'warning' | 'danger';
  title?: string;
  children: ReactNode;
  role?: 'alert' | 'status';
}) {
  const icon: IconName =
    tone === 'success' ? 'check' : tone === 'warning' || tone === 'danger' ? 'alert' : 'info';
  return (
    <div className={`callout callout-${tone}`} role={role}>
      <Icon name={icon} size={18} />
      <div className="callout-body">
        {title && <strong className="callout-title">{title}</strong>}
        <div>{children}</div>
      </div>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: IconName;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <Icon name={icon} size={22} />
      </div>
      <p className="empty-title">{title}</p>
      {description && <p className="empty-desc">{description}</p>}
      {action}
    </div>
  );
}
