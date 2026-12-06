import type { Application, Resource } from './applications';
import type { DeliveryAttempt, DeliverySession } from './delivery_state';

export type Project = { id: string; name: string; host: string; issuer: string; state: 'active' | 'draft' | 'suspended' | 'retired' };
export type Role = 'member' | 'admin';
export type Member = { id: string; email: string; role: Role; disabled: boolean };
export type InviteStatus = 'pending' | 'accepted' | 'expired' | 'revoked' | 'replaced';
export type Invitation = { id: string; email: string; status: InviteStatus; role: Role; purpose: string; groups: string[]; expires_at: string };
export type InviteLink = { email: string; url: string; expires_at: string };
export type Grant = { client_id: string; user_id: string };
export type Group = { id: string; name: string; member_ids: string[] };
export type GroupGrant = { client_id: string; group_id: string };
export type AccessSource = Grant & { group_id: string | null };
export type Details = DeliverySession & {
  has_passkeys?: boolean;
  current_account_id: string;
  applications: Application[];
  resources: Resource[];
  project: Project;
  members: Member[];
  invites: Invitation[];
  grants: Grant[];
  groups: Group[];
  group_grants: GroupGrant[];
  access: AccessSource[];
};
export type Credential =
  | { links: InviteLink[] }
  | { url: string; recovery?: boolean; revoke_passkeys?: boolean };
export type PendingDelivery = {
  attempt: DeliveryAttempt;
  session: DeliverySession;
  project: Project;
  target: string;
  credential?: Credential;
  groups?: string[];
};
export type Section = 'overview' | 'members' | 'groups' | 'applications' | 'resources' | 'audit';

export type ChangeProject = <T = void>(action: string, body: unknown, method?: 'PATCH' | 'DELETE',
  options?: { expectedStatus?: number; onSuccess?: (result: T) => void },
) => Promise<T>;
export type PrepareDelivery = (project: Project, target: string,
  action: '/invite' | '/invite/resend' | '/recover', body: unknown, groups?: string[],
) => Promise<void>;
export type ApplicationDialog = { kind: 'add'; resourceId?: string } | { kind: 'edit' | 'delete'; application: Application };
export type ResourceDialog = { kind: 'add' } | { kind: 'edit' | 'delete'; resource: Resource };
export type WorkspaceIndex = ReturnType<typeof buildWorkspaceIndex>;

export function buildWorkspaceIndex(details?: Details) {
  const memberById = new Map<string, Member>();
  const groupById = new Map<string, Group>();
  const groupsByMemberId = new Map<string, Group[]>();
  const membersByGroupId = new Map<string, Member[]>();
  const memberIdsByGroupId = new Map<string, Set<string>>();
  const disabledEmails = new Set<string>();
  const applicationById = new Map<string, Application>();
  const applicationsByGroupId = new Map<string, string[]>();
  const directGrantsByClient = new Map<string, Set<string>>();
  const groupGrantsByClient = new Map<string, Set<string>>();
  const accessByClientUser = new Map<string, Map<string, AccessSource[]>>();
  let activeAdminCount = 0;

  for (const group of details?.groups ?? []) {
    groupById.set(group.id, group);
    memberIdsByGroupId.set(group.id, new Set(group.member_ids));
    membersByGroupId.set(group.id, []);
    applicationsByGroupId.set(group.id, []);
    for (const id of group.member_ids) {
      const groups = groupsByMemberId.get(id);
      if (groups) groups.push(group);
      else groupsByMemberId.set(id, [group]);
    }
  }
  for (const member of details?.members ?? []) {
    memberById.set(member.id, member);
    if (member.disabled) disabledEmails.add(member.email);
    else if (member.role === 'admin') activeAdminCount++;
    for (const group of groupsByMemberId.get(member.id) ?? []) membersByGroupId.get(group.id)?.push(member);
  }
  for (const application of details?.applications ?? []) applicationById.set(application.id, application);
  for (const { client_id, user_id } of details?.grants ?? []) {
    const users = directGrantsByClient.get(client_id);
    if (users) users.add(user_id);
    else directGrantsByClient.set(client_id, new Set([user_id]));
  }
  for (const { client_id, group_id } of details?.group_grants ?? []) {
    const groups = groupGrantsByClient.get(client_id);
    if (groups) groups.add(group_id);
    else groupGrantsByClient.set(client_id, new Set([group_id]));
  }
  for (const application of details?.applications ?? []) {
    if (!application.oidc_enabled) continue;
    for (const id of groupGrantsByClient.get(application.id) ?? []) applicationsByGroupId.get(id)?.push(application.name);
  }
  for (const source of details?.access ?? []) {
    let users = accessByClientUser.get(source.client_id);
    if (!users) {
      users = new Map();
      accessByClientUser.set(source.client_id, users);
    }
    const sources = users.get(source.user_id);
    if (sources) sources.push(source);
    else users.set(source.user_id, [source]);
  }
  return {
    memberById, groupById, groupsByMemberId, membersByGroupId, memberIdsByGroupId, disabledEmails,
    applicationById, applicationsByGroupId, directGrantsByClient, groupGrantsByClient, accessByClientUser, activeAdminCount,
  };
}
