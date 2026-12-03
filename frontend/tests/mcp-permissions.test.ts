import { expect, test } from 'bun:test';
import { groupPermissionSources } from '../src/mcp_resource';

test('groups deduplicated permissions in resource scope order with groups first', () => {
  expect(groupPermissionSources([
    { kind: 'member', subject: 'alice', scope: 'unknown-z' },
    { kind: 'group', subject: 'readers', scope: 'read' },
    { kind: 'member', subject: 'alice', scope: 'read' },
    { kind: 'member', subject: 'alice', scope: 'write' },
    { kind: 'member', subject: 'alice', scope: 'write' },
    { kind: 'member', subject: 'alice', scope: 'unknown-a' },
    { kind: 'group', subject: 'readers', scope: 'write' },
    { kind: 'member', subject: 'bob', scope: 'read' },
  ], [
    { scope: 'write', description: 'Write notes' },
    { scope: 'read', description: 'Read notes' },
  ], new Map([
    ['alice', { email: 'alice@example.org', disabled: true }],
    ['bob', { email: 'Bob@example.org', disabled: false }],
  ]), new Map([
    ['readers', { name: 'Sample readers' }],
  ]))).toEqual([
    { key: 'group:readers', kind: 'group', subject: 'readers', label: 'Sample readers', disabled: false, scopes: ['write', 'read'] },
    { key: 'member:alice', kind: 'member', subject: 'alice', label: 'alice@example.org', disabled: true, scopes: ['write', 'read', 'unknown-a', 'unknown-z'] },
    { key: 'member:bob', kind: 'member', subject: 'bob', label: 'Bob@example.org', disabled: false, scopes: ['read'] },
  ]);
});
