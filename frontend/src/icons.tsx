export type IconName =
  | 'logo'
  | 'passkey'
  | 'eye'
  | 'eye-off'
  | 'chevron-down'
  | 'chevron-right'
  | 'copy'
  | 'check'
  | 'alert'
  | 'info'
  | 'shield'
  | 'globe'
  | 'folder'
  | 'users'
  | 'layers'
  | 'apps'
  | 'plug'
  | 'audit'
  | 'plus'
  | 'menu'
  | 'x'
  | 'external'
  | 'refresh'
  | 'lock'
  | 'logout'
  | 'user';

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  const common = {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.85,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true as const,
    className,
  };

  switch (name) {
    case 'logo':
      return (
        <svg {...common} strokeWidth={2}>
          <path d="M12 3L4.5 6.5V12.5C4.5 16.9 7.7 20.4 12 21.5C16.3 20.4 19.5 16.9 19.5 12.5V6.5L12 3Z" />
          <path d="M9.5 11.2C9.5 9.8 10.6 8.8 12 8.8C13.4 8.8 14.5 9.7 14.5 11C14.5 12.5 12.8 12.7 12 13.4V14.8" />
          <circle cx="12" cy="17.2" r="0.6" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'passkey':
      return (
        <svg {...common}>
          <circle cx="9.5" cy="9.5" r="4" />
          <path d="M12.5 12.5L20 20" />
          <path d="M17.5 17.5L19.5 15.5" />
          <path d="M15 15L17 13" />
        </svg>
      );
    case 'eye':
      return (
        <svg {...common}>
          <path d="M2.5 12S6 5.5 12 5.5S21.5 12 21.5 12S18 18.5 12 18.5S2.5 12 2.5 12Z" />
          <circle cx="12" cy="12" r="3" />
        </svg>
      );
    case 'eye-off':
      return (
        <svg {...common}>
          <path d="M3 3L21 21" />
          <path d="M10.6 10.6A2.9 2.9 0 0 0 13.4 13.4" />
          <path d="M9.4 5.8A10.7 10.7 0 0 1 12 5.5C18 5.5 21.5 12 21.5 12A17.7 17.7 0 0 1 17.7 16.4" />
          <path d="M6.4 7.5A17.4 17.4 0 0 0 2.5 12S6 18.5 12 18.5C13.3 18.5 14.5 18.2 15.6 17.7" />
        </svg>
      );
    case 'chevron-down':
      return (
        <svg {...common}>
          <path d="M6 9L12 15L18 9" />
        </svg>
      );
    case 'chevron-right':
      return (
        <svg {...common}>
          <path d="M9 6L15 12L9 18" />
        </svg>
      );
    case 'copy':
      return (
        <svg {...common}>
          <rect x="9" y="9" width="11" height="11" rx="2" />
          <path d="M5 15H4A2 2 0 0 1 2 13V4A2 2 0 0 1 4 2H13A2 2 0 0 1 15 4V5" />
        </svg>
      );
    case 'check':
      return (
        <svg {...common}>
          <path d="M5 12.5L9.5 17L19 7.5" />
        </svg>
      );
    case 'alert':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M12 7.5V12.5" />
          <circle cx="12" cy="16.2" r="0.65" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'info':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M12 11V16.5" />
          <circle cx="12" cy="7.8" r="0.65" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'shield':
      return (
        <svg {...common}>
          <path d="M12 3L4.5 6.5V12.5C4.5 16.9 7.7 20.4 12 21.5C16.3 20.4 19.5 16.9 19.5 12.5V6.5L12 3Z" />
          <path d="M9 12.5L11 14.5L15.5 10" />
        </svg>
      );
    case 'globe':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9.5" />
          <path d="M2.5 12H21.5" />
          <path d="M12 2.5C14.7 5.2 16 8.5 16 12C16 15.5 14.7 18.8 12 21.5C9.3 18.8 8 15.5 8 12C8 8.5 9.3 5.2 12 2.5Z" />
        </svg>
      );
    case 'folder':
      return (
        <svg {...common}>
          <path d="M3 7.5A2 2 0 0 1 5 5.5H9.2L11 7.5H19A2 2 0 0 1 21 9.5V17.5A2 2 0 0 1 19 19.5H5A2 2 0 0 1 3 17.5V7.5Z" />
        </svg>
      );
    case 'users':
      return (
        <svg {...common}>
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 19C3.5 15.8 6 14 9 14C12 14 14.5 15.8 15 19" />
          <path d="M16.5 6.5A3 3 0 0 1 16.5 11.5" />
          <path d="M17.5 14.5C19.5 15 20.8 16.5 21 19" />
        </svg>
      );
    case 'layers':
      return (
        <svg {...common}>
          <path d="M12 3L3 8L12 13L21 8L12 3Z" />
          <path d="M3 12.5L12 17.5L21 12.5" />
          <path d="M3 17L12 22L21 17" />
        </svg>
      );
    case 'apps':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="16" rx="2.5" />
          <path d="M3 9H21" />
          <circle cx="6.5" cy="6.5" r="0.6" fill="currentColor" stroke="none" />
          <circle cx="9.2" cy="6.5" r="0.6" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'plug':
      return (
        <svg {...common}>
          <path d="M9 3V8" />
          <path d="M15 3V8" />
          <path d="M7 8H17V11.5A5 5 0 0 1 12 16.5A5 5 0 0 1 7 11.5V8Z" />
          <path d="M12 16.5V21" />
        </svg>
      );
    case 'audit':
      return (
        <svg {...common}>
          <path d="M4 12H8L10.5 6L13.5 18L16 12H20" />
        </svg>
      );
    case 'plus':
      return (
        <svg {...common}>
          <path d="M12 5V19" />
          <path d="M5 12H19" />
        </svg>
      );
    case 'menu':
      return (
        <svg {...common}>
          <path d="M4 7H20" />
          <path d="M4 12H20" />
          <path d="M4 17H20" />
        </svg>
      );
    case 'x':
      return (
        <svg {...common}>
          <path d="M6 6L18 18" />
          <path d="M18 6L6 18" />
        </svg>
      );
    case 'external':
      return (
        <svg {...common}>
          <path d="M14 4H20V10" />
          <path d="M10 14L20 4" />
          <path d="M18 14V18A2 2 0 0 1 16 20H6A2 2 0 0 1 4 18V8A2 2 0 0 1 6 6H10" />
        </svg>
      );
    case 'refresh':
      return (
        <svg {...common}>
          <path d="M20 12A8 8 0 1 1 17.6 6.3" />
          <path d="M20 4V9H15" />
        </svg>
      );
    case 'lock':
      return (
        <svg {...common}>
          <rect x="4" y="11" width="16" height="10" rx="2" />
          <path d="M8 11V7A4 4 0 0 1 16 7V11" />
        </svg>
      );
    case 'logout':
      return (
        <svg {...common}>
          <path d="M9 21H5A2 2 0 0 1 3 19V5A2 2 0 0 1 5 3H9" />
          <path d="M16 17L21 12L16 7" />
          <path d="M21 12H9" />
        </svg>
      );
    case 'user':
      return (
        <svg {...common}>
          <circle cx="12" cy="8" r="4" />
          <path d="M4.5 20C5.3 16.2 8.2 14 12 14C15.8 14 18.7 16.2 19.5 20" />
        </svg>
      );
  }
}
