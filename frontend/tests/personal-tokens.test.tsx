import { expect, spyOn, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { trackMemberRead } from '../src/account_portal';
import * as i18n from '../src/i18n/context';
import messages from '../src/i18n/messages/en';
import {
  compactResourceUri, CreatePersonalTokenForm, defaultPersonalTokenScopes, groupPersonalTokensByResource,
  MAX_PERSONAL_TOKENS_PER_RESOURCE, personalTokenMcpConfig, personalTokenMcpSlug,
  updateTokenDialog, type MemberPersonalToken, type PersonalTokenResource,
} from '../src/personal_tokens';

const email = 'member@example.test';
const opaque: PersonalTokenResource = {
  id: 'sample', name: 'Sample API', uri: 'https://example.test/mcp', access_token_format: 'opaque',
  jwt_include_email: false, scopes: [{ name: 'sample.read', description: 'Read samples' }],
};
const jwt: PersonalTokenResource = {
  ...opaque, id: 'notes', name: 'Fast Note Sync MCP', access_token_format: 'jwt', jwt_include_email: true,
  scopes: [...opaque.scopes, { name: 'sample.summary', description: 'Summarize samples' }],
};
const issued = {
  name: 'Fixture token', token: 'synthetic-token', resource_name: opaque.name, resource_uri: opaque.uri,
  access_token_format: opaque.access_token_format, expires_at: '2026-12-11T00:00:00Z',
};

const originalSession = { id: 'member', current_session_id: 'original' };
test.each([
  { name: '401', result: 'unauthenticated', account: undefined },
  { name: 'changed session', result: 'ok', account: { ...originalSession, current_session_id: 'replacement' } },
  { name: 'changed account', result: 'account_changed', account: { ...originalSession, id: 'other' } },
  { name: '500', result: 'refresh_failed', account: originalSession },
] as const)('a superseded token refresh waits for the newer $name response', async ({ result, account }) => {
  const latest: Parameters<typeof trackMemberRead>[0] = { current: undefined };
  const older = Promise.withResolvers<void>();
  const newer = Promise.withResolvers<void>();
  let currentAccount: { id: string; current_session_id: string } | undefined = originalSession;
  let completed = false;
  const refresh = trackMemberRead(latest, () => older.promise).then(outcome => {
    completed = true;
    return { outcome, account: currentAccount };
  });
  const replacement = trackMemberRead(latest, async () => {
    await newer.promise;
    currentAccount = account;
    return result;
  });

  older.resolve();
  await Bun.sleep(0);
  expect(completed).toBe(false);
  newer.resolve();
  await expect(refresh).resolves.toEqual({ outcome: result, account });
  await replacement;
});

function render(resource: PersonalTokenResource) {
  const translator = spyOn(i18n, 'useI18n').mockReturnValue({
    t: (key: keyof typeof messages, values: Record<string, string> = {}) =>
      messages[key].replace(/\{\{(\w+)\}\}/g, (match, name) => values[name] ?? match),
    formatError: String,
  } as unknown as ReturnType<typeof i18n.useI18n>);
  try {
    return renderToStaticMarkup(<CreatePersonalTokenForm resource={resource} email={email}
      onClose={() => {}} createToken={async () => {}} />);
  } finally {
    translator.mockRestore();
  }
}

test('one resource is selected automatically and its only scope starts checked', () => {
  expect(defaultPersonalTokenScopes(opaque)).toEqual(['sample.read']);
  const markup = render(opaque);
  expect(markup).toContain(opaque.uri);
  expect(markup).toContain(messages.targetApiResourceLabel);
  expect(markup).toContain('pat-target-card');
  expect(markup).toContain(messages.targetApiResourceHelp);
  expect(markup).not.toContain('<select');
  expect(markup).toMatch(/<input[^>]*type="checkbox"[^>]*checked/);
  expect(markup).toMatch(/aria-checked="true"[^>]*>7 days/);
});

test('multiple scopes default to none', () => {
  expect(defaultPersonalTokenScopes(jwt)).toEqual([]);
  const selected = render(jwt);
  expect(selected).toContain('sample.read');
  expect(selected).toContain('sample.summary');
  expect(selected).not.toMatch(/<input[^>]*type="checkbox"[^>]*checked/);
  expect(selected).toContain(messages.selectAtLeastOneScope);
});

test('opaque issuance omits signed-token disclosures', () => {
  const markup = render(opaque);
  expect(markup).not.toContain('JWKS');
  expect(markup).not.toContain(email);
});

test('signed issuance discloses email and JWKS caching', () => {
  const markup = render(jwt);
  expect(markup).toContain(email);
  expect(markup).toContain(jwt.name);
  expect(markup).toContain(messages.personalTokenJwtCacheNotice);
});

test('signed issuance with email disabled discloses JWKS caching only', () => {
  const markup = render({ ...jwt, jwt_include_email: false });
  expect(markup).toContain(messages.personalTokenJwtCacheNotice);
  expect(markup).not.toContain(email);
});

test('one-time delivery generates MCP JSON with the resource URL and authorization header', () => {
  expect(JSON.parse(personalTokenMcpConfig(issued))).toEqual({
    mcpServers: { 'sample-api': { url: opaque.uri, headers: { Authorization: 'Bearer synthetic-token' } } },
  });
});

test('closing one-time delivery clears the token before reopening', () => {
  const create = updateTokenDialog(null, { type: 'open', openId: 1, resourceId: opaque.id });
  const delivery = updateTokenDialog(create, { type: 'issued', openId: 1, issued });
  expect(delivery).toEqual({ kind: 'issued', issued });
  const closed = updateTokenDialog(delivery, { type: 'close' });
  expect(closed).toBeNull();
  expect(updateTokenDialog(closed, { type: 'open', openId: 2, resourceId: opaque.id })).toEqual({ kind: 'creating', openId: 2, resourceId: opaque.id });
});

test('closing while issuance is pending discards the late token', () => {
  const create = updateTokenDialog(null, { type: 'open', openId: 1, resourceId: opaque.id });
  const closed = updateTokenDialog(create, { type: 'close' });
  expect(updateTokenDialog(closed, { type: 'issued', openId: 1, issued })).toBeNull();
});

test('reopening discards the first response and accepts the second', () => {
  const first = updateTokenDialog(null, { type: 'open', openId: 1, resourceId: opaque.id });
  const closed = updateTokenDialog(first, { type: 'close' });
  const second = updateTokenDialog(closed, { type: 'open', openId: 2, resourceId: opaque.id });
  expect(updateTokenDialog(second, { type: 'issued', openId: 1, issued })).toBe(second);
  expect(updateTokenDialog(second, { type: 'issued', openId: 2, issued })).toEqual({ kind: 'issued', issued });
});

test('PAT groups retain eligible resources and sort unavailable resources by name', () => {
  function token(id: string, resourceId: string, name: string): MemberPersonalToken {
    return {
      id, name: 'Token ' + id, resource_id: resourceId, resource_name: name, resource_uri: opaque.uri,
      access_token_format: 'opaque', scopes: ['sample.read'], created_at: issued.expires_at,
      expires_at: issued.expires_at, last_used_at: null,
    };
  }
  const known = token('1', opaque.id, 'Stale resource name');
  const unavailable = token('2', 'removed', 'Removed API');
  const another = token('3', 'hidden', 'Archived API');
  const groups = groupPersonalTokensByResource([jwt, opaque], [known, unavailable, another]);
  expect(groups.map(group => group.name)).toEqual([jwt.name, opaque.name, 'Archived API', 'Removed API']);
  expect(groups.map(group => group.tokens)).toEqual([[], [known], [another], [unavailable]]);
  expect(groups.map(group => group.resource)).toEqual([jwt, opaque, undefined, undefined]);
  expect(MAX_PERSONAL_TOKENS_PER_RESOURCE).toBe(5);
});

test('compact PAT resource URIs keep ports, paths, and query strings', () => {
  expect(compactResourceUri('https://example.test:8443/')).toBe('example.test:8443');
  expect(compactResourceUri('http://example.test:8443/api/')).toBe('example.test:8443/api/');
  expect(compactResourceUri('https://example.test/?env=test')).toBe('example.test/?env=test');
});

test.each([
  ['Sample API', 'https://example.test/mcp', 'sample-api'],
  ['笔记服务', 'https://fns.example.com/api/mcp', 'fns-example-com-mcp'],
  ['笔记服务', 'https://notes.example.com/', 'notes-example-com'],
  ['笔记服务', 'https://notes.example.com/%E7%AC%94%E8%AE%B0', 'notes-example-com'],
  ['笔记服务', 'https://notes.example.com/%FF', 'notes-example-com'],
  ['笔记服务', 'not-a-url', 'mcp'],
])('MCP server slug for %s at %s', (name, uri, slug) => {
  expect(personalTokenMcpSlug(name, uri)).toBe(slug);
});
