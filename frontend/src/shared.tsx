import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Label from '@radix-ui/react-label';
import './style.css';

let csrf = '';
type RequestOptions = {deliverySession?:string; isCurrent?:()=>boolean};
export async function api<T>(path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  return send<T>(path, body, true, options);
}
async function send<T>(path:string, body:unknown, refresh:boolean, options?:RequestOptions): Promise<T> {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf,
      ...(options?.deliverySession ? {'X-Signstead-Delivery-Session':options.deliverySession} : {}) },
    body: JSON.stringify(body)
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    const code = error.error ?? 'server_error';
    if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
    const console = path.startsWith('/api/console/');
    const project = path.startsWith('/api/project/');
    if (refresh && code === 'csrf_expired' && (console || project)) {
      await init(console ? '/api/console/csrf' : '/api/project/csrf');
      if (options?.isCurrent?.() === false) throw new ApiError(response.status, code);
      if (path === '/api/console/login' || path === '/api/console/admin-invite'
        || path === '/api/console/recovery/preview' || path === '/api/project/invite'
        || path === '/api/project/recover') return send<T>(path, body, false, options);
      throw new ApiError(response.status, 'csrf_refreshed');
    }
    if (console && ['authentication_required','recent_login_required'].includes(code)) {
      window.dispatchEvent(new CustomEvent('signstead-console-auth',{ detail:code }));
    }
    throw new ApiError(response.status, code);
  }
  return response.status === 204 ? undefined as T : response.json();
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
  constructor(public status: number, code: string) { super(code); }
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
  passkey_account_changed: ['The signed-in account changed. Review the current account and confirm your identity before continuing.',
    '登录账号已切换。请核对当前账号并确认身份后继续。'],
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
  domain_check_changed: ['The domain reservation or check changed. Review the current details before confirming again.',
    '域名占位或核验已变更，请核对当前详情后再确认。'],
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
  recent_login_required: ['Confirm your password, then retry this change.', '请确认密码后重试此操作。'],
  try_again_later: ['Too many requests. Try again shortly.', '请求过多，请稍后重试。'],
  server_error: ['The request could not be completed. Try again.', '无法完成请求，请重试。'],
};
export function message(error: unknown, zh: boolean) {
  return (errorText[error instanceof Error ? error.message : ''] ?? errorText.server_error)[zh ? 1 : 0];
}
export function useLanguage() {
  const [lang, setLang] = useState(() => {
    const selected = localStorage.getItem('signstead-language');
    const requested = new URLSearchParams(location.search).get('lang');
    return (selected ?? requested) === 'zh-CN' ? 'zh-CN' : 'en';
  });
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  const zh = lang === 'zh-CN';
  return {
    zh,
    t: (en: string, cn: string) => zh ? cn : en,
    switcher: <label className="language"><span className="sr-only">{zh ? '语言' : 'Language'}</span>
      <select value={lang} onChange={e => {
        localStorage.setItem('signstead-language', e.target.value);
        setLang(e.target.value);
      }}><option value="en">English</option><option value="zh-CN">简体中文</option></select>
    </label>
  };
}
export function Brand() {
  return <div className="brand"><span className="brand-mark" aria-hidden="true">S</span>Signstead</div>;
}
export function Field({ name, label, type = 'text', autocomplete, minLength, maxLength, initial }: {
  name: string; label: string; type?: string; autocomplete?: string; minLength?: number; maxLength?: number; initial?: string;
}) {
  return <div className="field"><Label.Root htmlFor={name}>{label}</Label.Root>
    <input id={name} name={name} type={type} required autoComplete={autocomplete} minLength={minLength} maxLength={maxLength} defaultValue={initial}/>
  </div>;
}
export function Form({ children, action, zh, submit, secondary = false, disabled = false }: {
  children?: ReactNode; action: (fields: Record<string, string>) => Promise<void>;
  zh: boolean; submit: string; secondary?: boolean; disabled?: boolean;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();
  useEffect(() => {
    if (!(error instanceof ApiError) || error.message !== 'recent_login_required') return;
    const clear = () => setError(undefined);
    window.addEventListener('signstead-console-reauthenticated', clear);
    return () => window.removeEventListener('signstead-console-reauthenticated', clear);
  }, [error]);
  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || disabled) return;
    setPending(true);
    setError(undefined);
    const fields = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>;
    try { await action(fields); }
    catch (error) { setError(error); }
    finally { setPending(false); }
  }
  return <form onSubmit={send}>
    {children}
    {Boolean(error) && <p className="error" role="alert">{message(error, zh)}</p>}
    <button className={secondary ? 'secondary' : ''} disabled={pending || disabled}>{pending ? (zh ? '处理中…' : 'Working…') : submit}</button>
  </form>;
}
export function Delivery({ title, children, close, closeLabel }: {
  title: string; children: ReactNode; close: () => void; closeLabel: string;
}) {
  return <Dialog.Root open onOpenChange={open => { if (!open) close(); }}>
    <Dialog.Portal><Dialog.Overlay className="overlay"/><Dialog.Content className="dialog" aria-describedby={undefined}
      onEscapeKeyDown={event => event.preventDefault()} onPointerDownOutside={event => event.preventDefault()}>
      <Dialog.Title>{title}</Dialog.Title>{children}
      <Dialog.Close asChild><button type="button">{closeLabel}</button></Dialog.Close>
    </Dialog.Content></Dialog.Portal>
  </Dialog.Root>;
}
export function CopyCredential({ value, label, zh }: {value:string; label:string; zh:boolean}) {
  const [copied, setCopied] = useState<boolean>();
  return <div>
    <input readOnly aria-label={label} value={value} onFocus={e => e.target.select()}/>
    <button type="button" className="secondary" onClick={async () => {
      try { await navigator.clipboard.writeText(value); setCopied(true); }
      catch { setCopied(false); }
    }}>{zh ? '复制' : 'Copy'}</button>
    {copied !== undefined && <p role="status">{copied ? (zh ? '已复制' : 'Copied') : (zh ? '请手动复制。' : 'Copy the value manually.')}</p>}
  </div>;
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
