import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Label from '@radix-ui/react-label';
import './style.css';

/* ==========================================================================
   API, CSRF, Error Handling & Link Token
   ========================================================================== */
let csrf = '';
type RequestOptions = { deliverySession?: string; isCurrent?: () => boolean };

export async function api<T>(path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  return send<T>(path, body, true, options);
}

async function send<T>(path: string, body: unknown, refresh: boolean, options?: RequestOptions): Promise<T> {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf,
      ...(options?.deliverySession ? { 'X-Signstead-Delivery-Session': options.deliverySession } : {}),
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    const code = error.error ?? 'server_error';
    if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
    const isConsole = path.startsWith('/api/console/');
    const isProject = path.startsWith('/api/project/');
    if (refresh && code === 'csrf_expired' && (isConsole || isProject)) {
      await init(isConsole ? '/api/console/csrf' : '/api/project/csrf');
      if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
      if (
        path === '/api/console/login' ||
        path === '/api/console/admin-invite' ||
        path === '/api/console/recovery/preview' ||
        path === '/api/project/invite' ||
        path === '/api/project/recover'
      ) {
        return send<T>(path, body, false, options);
      }
      throw new ApiError(response.status, 'csrf_refreshed');
    }
    if (isConsole && ['authentication_required', 'recent_login_required'].includes(code)) {
      window.dispatchEvent(new CustomEvent('signstead-console-auth', { detail: code }));
    }
    throw new ApiError(response.status, code);
  }
  return response.status === 204 ? (undefined as T) : response.json();
}

export async function init(path: string) {
  const initialize = () => api<{ csrf: string; project?: string }>(path);
  const result = await (navigator.locks
    ? navigator.locks.request('signstead-csrf', initialize)
    : initialize());
  csrf = result.csrf;
  return result.project ?? '';
}

export class ApiError extends Error {
  constructor(public status: number, code: string) {
    super(code);
  }
}

export const errorText: Record<string, [string, string]> = {
  csrf_expired: ['This form expired. Reopen the page and try again.', '表单已过期，请重新打开页面后再试。'],
  csrf_refreshed: ['This form was refreshed. Review the change and submit again.', '表单已刷新，请核对变更后再次提交。'],
  invalid_admin_scope: ['Choose instance access or one or more projects that have not been retired.', '请选择实例管理权限，或选择一个或多个未退役项目。'],
  invalid_admin_invite: ['This administrator invitation expired, was revoked, or was already used.', '此管理员邀请已过期、已撤销或已使用。'],
  invalid_member_recovery: ['This password recovery link expired or was already used.', '此密码恢复链接已过期或已使用。'],
  invalid_admin_recovery: ['This recovery link expired or was already used.', '此恢复链接已过期或已使用。'],
  admin_sign_in_to_accept: ['Sign in to your existing console account to accept this invitation.', '请登录现有控制台账号以接受邀请。'],
  admin_invite_wrong_account: ['Switch to the console account named on this invitation.', '请切换至此邀请指定的控制台账号。'],
  administrator_disabled: ['This console account is disabled.', '此控制台账号已禁用。'],
  last_instance_admin: ['The last active instance administrator must keep instance access.', '必须保留最后一位有效实例管理员的实例管理权限。'],
  access_denied: ['Access denied.', '访问被拒绝。'],
  authentication_required: ['Your session expired. Sign in again.', '会话已过期，请重新登录。'],
  invalid_credentials: ['Check your email and password.', '请检查邮箱和密码。'],
  invalid_authorization: ['This website sign-in request expired or was already used. Start again from the website.', '此网站登录请求已过期或已使用，请从网站重新发起登录。'],
  already_claimed: ['This installation has already been claimed.', '此实例已被认领。'],
  group_name_taken: ['This project already has a group with that name.', '此项目已有同名用户组。'],
  mcp_resource_already_registered: ['This resource URI is already registered in this project.', '此资源 URI 已在本项目登记。'],
  already_exists: ['This login host is already reserved.', '该登录域名已被占用。'],
  already_member: ['This person is already a member.', '此账号已是成员。'],
  invalid_claim: ['This claim link has expired or is invalid.', '此认领链接已过期或无效。'],
  invalid_invite_batch: ['Enter between 1 and 50 valid addresses and choose a duration of 1 to 30 days. No invitations were created.', '请输入 1 至 50 个有效邮箱，并选择 1 至 30 天的有效期。未签发任何邀请。'],
  duplicate_invite_email: ['An email address appears more than once. No invitations were created.', '存在重复邮箱。未签发任何邀请。'],
  invite_already_pending: ['At least one recipient has a pending invitation. Use the invitation list to resend it. No invitations were created.', '至少一位收件人已有待接受邀请。请在邀请列表重新签发。未签发任何邀请。'],
  invite_batch_already_sent: ['This batch was already issued. Use the invitation list to replace any link you could not copy.', '此批次已签发。若未能复制链接，请在邀请列表重新签发。'],
  invite_status_changed: ['This invitation has changed. Review the refreshed invitation list.', '此邀请的状态已变更。请核对更新后的邀请列表。'],
  invite_member_disabled: ['At least one recipient is a disabled member. Enable the account before inviting it. No invitations were created.', '至少一位收件人的账号已禁用。请先启用账号。未签发任何邀请。'],
  invalid_invite: ['This invitation has expired, was used, or is invalid.', '此邀请已过期、已使用或无效。'],
  invalid_email: ['Enter a valid email address.', '请输入有效的邮箱地址。'],
  invalid_name: ['Enter a name of up to 100 characters.', '请输入不超过 100 个字符的名称。'],
  passkey_account_changed: ['The signed-in account changed. Review the current account and confirm your identity before continuing.', '登录账号已切换。请核对当前账号并确认身份后继续。'],
  passkey_invalid: ['This passkey request expired or could not be verified. Try again.', '通行密钥请求已过期或无法验证，请重试。'],
  passkey_missing: ['This account has no passkey for this sign-in address. Use your password.', '此账号在该登录地址没有通行密钥，请使用密码。'],
  passkey_cancelled: ['The passkey operation did not complete. Try again or use your password.', '通行密钥操作未完成，请重试或使用密码。'],
  passkey_duplicate: ['This authenticator already holds a passkey for this account.', '此验证器已保存此账号的通行密钥。'],
  passkey_limit: ['You can keep up to eight passkeys for this sign-in address.', '此登录地址最多可保留八枚通行密钥。'],
  invalid_audit_filter: ['Check the audit filters, especially the correlation ID format (UUID) and UTC date range.', '请核对审计筛选条件，尤其是关联 ID 的 UUID 格式和 UTC 日期范围。'],
  audit_export_too_large: ['Limit the date range or narrow the filters to export at most 10,000 events.', '请缩小日期或筛选范围，每次最多导出 10,000 条事件。'],
  invalid_profile_name: ['Use a display name of 1–100 characters.', '请输入 1–100 个字符的显示名。'],
  invalid_profile_username: ['Enter a username using the listed format.', '请输入符合格式的用户名。'],
  profile_username_taken: ['That username is already in use in this project.', '该用户名在此项目中已被使用。'],
  profile_username_reserved: ['That username is reserved for a project account.', '该用户名保留给项目账号。'],
  profile_account_changed: ['The signed-in account changed. Review the current profile before editing.', '登录账号已切换，请核对当前资料后再编辑。'],
  profile_changed: ['The profile changed in another tab. Review the current values before editing.', '个人资料已在另一标签页修改。请核对当前资料后再编辑。'],
  security_session_changed: ['Your sign-in session changed. Review the current session before continuing.', '登录会话已更换，请核对当前会话后继续。'],
  password_unchanged: ['Choose a password different from your current password.', '请选择与当前密码不同的密码。'],
  password_mismatch: ['The two passwords must match.', '两次输入的密码必须一致。'],
  invalid_password: ['Use a password with at least 12 characters and at most 1024 bytes.', '密码至少 12 个字符，最多 1024 字节。'],
  invalid_mcp_uri: ['Enter the exact approved HTTPS URL.', '请输入已批准的准确 HTTPS URL。'],
  invalid_mcp_resource: ['Enter a resource URL without a query and define one or more scopes.', '请输入不带查询部分的资源 URL 并定义至少一个权限范围。'],
  invalid_mcp_scope: ['Choose registered scopes or enter unique scope identifiers with descriptions.', '请选择已登记的权限，或输入不重复的权限标识及说明。'],
  invalid_website_url: ['Use an exact HTTPS URL without a fragment.', '请输入不含片段的精确 HTTPS URL。'],
  invalid_client: ['Confirm first-party trust and enter valid URLs on the same website origin.', '请确认一方应用信任，并输入同一网站来源下的有效网址。'],
  project_state_changed: ['The project status changed. Review its current status and confirm again.', '项目状态已变更，请核对当前状态并重新确认。'],
  domain_check_changed: ['The domain reservation or check changed. Review the current details before confirming again.', '域名占位或核验已变更，请核对当前详情后再确认。'],
  domain_host_required: ['Confirm the candidate host before reserving it.', '请先确认候选域名，再为其占位。'],
  domain_proposal_changed: ['The candidate host changed. Review the current proposal before reserving it.', '候选域名已变更，请核对当前提报后再占位。'],
  retirement_confirmation_required: ['Confirm permanent retirement for the current project status.', '请按项目当前状态确认永久退役操作。'],
  delivery_project_inactive: ['The credential was created. The project is now inactive and the delivery was closed.', '凭据已创建。项目现已停用，交付窗口已关闭。'],
  domain_frozen: ['This login domain is already frozen. Its host cannot be changed here.', '此登录域名已冻结，无法在此更换。'],
  release_domain_first: ['Release the current reservation before changing the candidate.', '请先释放当前占位，再修改候选域名。'],
  domain_check_expired: ['The domain check is missing or expired. Start a new check.', '域名检查未开始或已过期，请重新发起检查。'],
  domain_ownership_required: ['Confirm domain ownership before continuing.', '请先确认域名所有权。'],
  domain_dns_unconfigured: ['The operator must configure a trusted DNS resolver.', '请让操作者配置受信 DNS 解析器。'],
  domain_dns_unavailable: ['The configured DNS resolver did not provide a usable answer. Verify the resolver and retry.', '已配置的 DNS 解析器未返回可用结果，请检查解析器后重试。'],
  domain_txt_mismatch: ['The expected TXT value was not found at the exact name. Check the record and try again.', '未在指定名称找到预期的 TXT 值，请检查记录后重试。'],
  domain_not_paused: ['This project is not paused.', '此项目未暂停。'],
  invalid_host: ['Enter a valid full DNS host name.', '请输入有效的完整 DNS 域名。'],
  invalid_probe: ['The HTTPS probe did not return the expected value.', 'HTTPS 探测未返回预期值。'],
  host_unavailable: ['This host is unavailable.', '此域名不可用。'],
  not_found: ['This item is unavailable.', '此项目不可用。'],
  project_not_active: ['Activate the project to continue.', '请先激活项目。'],
  secret_rotation_changed: ['The rotation state changed. Review the current status before retrying.', '轮换状态已变化。请查看当前状态后重试。'],
  recent_login_required: ['Confirm your identity, then retry this change.', '请确认身份后重试此操作。'],
  try_again_later: ['Too many requests. Try again shortly.', '请求过多，请稍后重试。'],
  server_error: ['The request could not be completed. Try again.', '无法完成请求，请重试。'],
};

export function message(error: unknown, zh: boolean) {
  return (errorText[error instanceof Error ? error.message : ''] ?? errorText.server_error)[zh ? 1 : 0];
}

function readLinkToken() {
  return new URLSearchParams(location.hash.slice(1)).get('token') ?? '';
}

export function useLinkToken() {
  const [token, setToken] = useState(readLinkToken);
  useEffect(() => {
    const clearHash = () => {
      if (location.hash) history.replaceState(null, '', location.pathname + location.search);
    };
    const update = () => {
      setToken(readLinkToken());
      clearHash();
    };
    clearHash();
    window.addEventListener('hashchange', update);
    return () => window.removeEventListener('hashchange', update);
  }, []);
  return token;
}

/* ==========================================================================
   1. Minimal Crisp Stroke Icons
   ========================================================================== */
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

/* ==========================================================================
   2. Brand, Language Toggle & Topbar
   ========================================================================== */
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

export function Brand() {
  return <BrandMark />;
}

export function LanguageToggle({
  lang,
  onChange,
}: {
  lang: 'en' | 'zh-CN';
  onChange: (next: 'en' | 'zh-CN') => void;
}) {
  return (
    <div className="lang-toggle" role="group" aria-label={lang === 'zh-CN' ? '语言切换' : 'Language'}>
      <button
        type="button"
        className="lang-toggle-btn"
        aria-pressed={lang === 'en'}
        onClick={() => onChange('en')}
      >
        EN
      </button>
      <button
        type="button"
        className="lang-toggle-btn"
        aria-pressed={lang === 'zh-CN'}
        onClick={() => onChange('zh-CN')}
      >
        中文
      </button>
    </div>
  );
}

export function useLanguage() {
  const [lang, setLangState] = useState<'en' | 'zh-CN'>(() => {
    const selected = localStorage.getItem('signstead-language');
    const requested = new URLSearchParams(location.search).get('lang');
    return (selected ?? requested) === 'zh-CN' ? 'zh-CN' : 'en';
  });
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const setLang = (next: 'en' | 'zh-CN') => {
    localStorage.setItem('signstead-language', next);
    setLangState(next);
  };
  const zh = lang === 'zh-CN';
  return {
    lang,
    setLang,
    zh,
    t: (en: string, cn: string) => (zh ? cn : en),
    switcher: <LanguageToggle lang={lang} onChange={setLang} />,
  };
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
  lang,
  onLangChange,
  onToggleMobileMenu,
  mobileMenuOpen,
  rightSlot,
}: {
  projectName?: string;
  homeHref?: string;
  email?: string;
  displayName?: string | null;
  securityHref?: string;
  lang: 'en' | 'zh-CN';
  onLangChange: (next: 'en' | 'zh-CN') => void;
  onToggleMobileMenu?: () => void;
  mobileMenuOpen?: boolean;
  rightSlot?: ReactNode;
}) {
  const zh = lang === 'zh-CN';
  return (
    <header className="topbar">
      <div className="topbar-left">
        {onToggleMobileMenu && (
          <button
            type="button"
            className="btn btn-ghost btn-icon btn-sm mobile-menu-btn"
            aria-label={
              mobileMenuOpen
                ? (zh ? '关闭导航菜单' : 'Close navigation')
                : (zh ? '打开导航菜单' : 'Open navigation')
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
        <LanguageToggle lang={lang} onChange={onLangChange} />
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
  dot = true,
}: {
  tone: BadgeTone;
  children: ReactNode;
  dot?: boolean;
}) {
  return (
    <span className={`badge badge-${tone}`}>
      {dot && <span className="badge-dot" aria-hidden="true" />}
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

/* ==========================================================================
   4. Form Primitives (Field, Form, SelectField, SegmentedControl, PasswordField, CopyValueField)
   ========================================================================== */
export function Field({
  id,
  name,
  label,
  type = 'text',
  autocomplete,
  minLength,
  maxLength,
  initial,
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
  required?: boolean;
  placeholder?: string;
  help?: string;
  readOnly?: boolean;
  full?: boolean;
  mono?: boolean;
  optionalLabel?: string;
}) {
  const fieldId = id ?? name;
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
        placeholder={placeholder}
        readOnly={readOnly}
      />
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'danger-outline' | 'ghost';

export function Form({
  children,
  action,
  zh,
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
}: {
  children?: ReactNode;
  action: (fields: Record<string, string>) => Promise<void>;
  zh: boolean;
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
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();

  useEffect(() => {
    if (!(error instanceof ApiError) || error.message !== 'recent_login_required') return;
    const clear = () => setError(undefined);
    window.addEventListener('signstead-console-reauthenticated', clear);
    return () => window.removeEventListener('signstead-console-reauthenticated', clear);
  }, [error]);

  async function sendForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || disabled) return;
    setPending(true);
    setError(undefined);
    const fields = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>;
    try {
      await action(fields);
    } catch (err) {
      setError(err);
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
          {message(error, zh)}
        </Callout>
      )}
      {!hideSubmit && (
        extraActions ? (
          <div className="btn-group">
            <button type="submit" className={btnClass} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (zh ? '处理中…' : 'Working…') : submit}
            </button>
            {extraActions}
          </div>
        ) : (
          <div>
            <button type="submit" className={btnClass} disabled={pending || disabled}>
              {pending ? <span className="spinner" aria-hidden="true" /> : submitIcon ? <Icon name={submitIcon} size={16} /> : null}
              {pending ? (zh ? '处理中…' : 'Working…') : submit}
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
  return (
    <div className="field field-full">
      <span className="field-label">{label}</span>
      {name && <input type="hidden" name={name} value={value} />}
      <div className="segmented" role="radiogroup" aria-label={label}>
        {options.map(option => (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={value === option.value}
            className="segmented-item"
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export function PasswordField({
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
  zh,
  full = true,
}: {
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
  zh: boolean;
  full?: boolean;
}) {
  const [visible, setVisible] = useState(false);
  const [uncontrolledLen, setUncontrolledLen] = useState(0);
  const autoId = useId();
  const inputId = id ?? name ?? autoId;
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
          aria-label={visible ? (zh ? '隐藏密码' : 'Hide password') : (zh ? '显示密码' : 'Show password')}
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
              <span
                aria-hidden="true"
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  background: 'currentColor',
                  opacity: 0.45,
                  display: 'inline-block',
                  marginInline: 4,
                }}
              />
            )}
            {zh ? `至少 ${minLength} 个字符` : `At least ${minLength} characters`}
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

export function CopyValueField({
  label,
  value,
  zh,
  help,
}: {
  label: string;
  value: string;
  zh: boolean;
  help?: string;
}) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'manual'>('idle');
  const id = useId();
  return (
    <div className="field field-full">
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
          className="btn btn-secondary"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(value);
              setStatus('copied');
            } catch {
              setStatus('manual');
            }
          }}
        >
          <Icon name={status === 'copied' ? 'check' : 'copy'} size={15} />
          {status === 'copied' ? (zh ? '已复制' : 'Copied') : (zh ? '复制' : 'Copy')}
        </button>
      </div>
      {status !== 'idle' && (
        <p className="field-help" role="status">
          {status === 'copied'
            ? (zh ? '已复制到剪贴板。' : 'Copied to clipboard.')
            : (zh ? '请手动选择并复制此值。' : 'Copy the value manually.')}
        </p>
      )}
      {help && <p className="field-help">{help}</p>}
    </div>
  );
}

export const CopyCredential = CopyValueField;

/* ==========================================================================
   5. Unified Single Login Domain Input
   ========================================================================== */
export function SingleLoginDomainField({
  id = 'project-login-host',
  name = 'host',
  value,
  onChange,
  preconfiguredHosts,
  zh,
  optional = true,
  readOnly = false,
  help,
}: {
  id?: string;
  name?: string;
  value: string;
  onChange: (host: string) => void;
  preconfiguredHosts: string[];
  zh: boolean;
  optional?: boolean;
  readOnly?: boolean;
  help?: string;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  return (
    <div className="field field-full">
      <div className="field-label-row">
        <Label.Root className="field-label" htmlFor={id}>
          {t('Login domain', '登录域名')}
        </Label.Root>
        {optional && <span className="field-optional">{t('Optional for draft', '保存草稿时可留空')}</span>}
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
        <div className="chip-row" aria-label={t('Pre-configured hosts', '已预配置的域名')}>
          <span className="field-help">{t('Pre-configured suggestions:', '已预配置建议域名：')}</span>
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
          t(
            'Ensure DNS and your HTTPS ingress (e.g. Caddy) route this hostname to Signstead. The console hostname cannot be used here.',
            '请确保 DNS 与 HTTPS 入口（例如 Caddy）已将该域名指向 Signstead。控制台域名不可用作项目登录域名。',
          )}
      </p>
    </div>
  );
}

/* ==========================================================================
   6. Member Identity Header & Optional Profile Editor (Unset / Partial / Set)
   ========================================================================== */
export function MemberIdentityHeader({
  email,
  displayName,
  username,
  zh,
  securityHref,
  onSignOut,
  signingOut = false,
}: {
  email: string;
  displayName?: string | null;
  username?: string | null;
  zh: boolean;
  securityHref: string;
  onSignOut: () => void;
  signingOut?: boolean;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const cleanName = displayName?.trim() || null;
  const cleanUser = username?.trim() || null;

  return (
    <section className="card">
      <div
        className="card-body"
        style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.875rem', minWidth: 0 }}>
          <AccountAvatar displayName={cleanName} large />
          <div style={{ minWidth: 0 }}>
            <h1 style={{ fontSize: 'clamp(1.05rem, 4vw, 1.25rem)', overflowWrap: 'anywhere' }}>
              {cleanName ?? email}
            </h1>
            <div className="item-row-meta" style={{ marginTop: '0.2rem' }}>
              {cleanName ? <span>{email}</span> : <span>{t('Display name: Not set', '显示名：未设置')}</span>}
              <span>·</span>
              {cleanUser ? <code>@{cleanUser}</code> : <span>{t('Username: Not set', '用户名：未设置')}</span>}
            </div>
          </div>
        </div>
        <div className="btn-group">
          <a className="btn btn-secondary" href={securityHref}>
            <Icon name="shield" size={16} />
            {t('Account security', '账号安全')}
          </a>
          <button type="button" className="btn btn-ghost" disabled={signingOut} onClick={onSignOut}>
            <Icon name="logout" size={16} />
            {signingOut ? t('Working…', '处理中…') : t('Sign out', '退出此项目')}
          </button>
        </div>
      </div>
    </section>
  );
}

export function MemberProfileFields({
  displayName,
  username,
  zh,
  onDisplayNameChange,
  onUsernameChange,
}: {
  displayName: string;
  username: string;
  zh: boolean;
  onDisplayNameChange: (val: string) => void;
  onUsernameChange: (val: string) => void;
}) {
  const t = (en: string, cn: string) => (zh ? cn : en);
  const dnUnset = !displayName.trim();
  const unUnset = !username.trim();
  return (
    <div className="form-grid-2">
      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-display-name">
            {t('Display name', '显示名')}
          </Label.Root>
          <span className="field-optional">
            {dnUnset ? t('Optional · Not set', '可选 · 未设置') : t('Optional', '可选')}
          </span>
        </div>
        <input
          id="profile-display-name"
          name="display_name"
          className="input"
          maxLength={100}
          value={displayName}
          placeholder={t('Leave blank if not needed', '未设置，可按需填写')}
          onChange={e => onDisplayNameChange(e.target.value)}
        />
        <p className="field-help">
          {t('Up to 100 characters. Clear and save to unset.', '最多 100 个字符；清空保存即可恢复为未设置。')}
        </p>
      </div>

      <div className="field field-full">
        <div className="field-label-row">
          <Label.Root className="field-label" htmlFor="profile-username">
            {t('Username', '用户名')}
          </Label.Root>
          <span className="field-optional">
            {unUnset ? t('Optional · Not set', '可选 · 未设置') : t('Optional', '可选')}
          </span>
        </div>
        <input
          id="profile-username"
          name="username"
          className="input mono"
          maxLength={48}
          value={username}
          placeholder={t('Leave blank if not needed', '未设置，可按需填写')}
          onChange={e => onUsernameChange(e.target.value)}
        />
        <p className="field-help">
          {t(
            'When set: 3–48 letters, numbers, periods, underscores, or hyphens, starting and ending with a letter or number.',
            '填写时须为 3–48 个英文字母、数字、句点、下划线或连字符，以字母或数字开头和结尾。',
          )}
        </p>
      </div>
    </div>
  );
}

/* ==========================================================================
   7. Radix Dialog Wrapper (Standard Modal + Guarded Delivery Modal)
   ========================================================================== */
export function ModalDialog({
  open,
  onClose,
  title,
  description,
  locked = false,
  zh = false,
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  locked?: boolean;
  zh?: boolean;
  footer?: ReactNode;
  children: ReactNode;
}) {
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
          className="dialog-content"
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
                  aria-label={zh ? '关闭' : 'Close'}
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
      {children}
    </ModalDialog>
  );
}
