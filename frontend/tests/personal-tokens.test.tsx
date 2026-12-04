import { expect, spyOn, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import * as i18n from '../src/i18n/context';
import messages from '../src/i18n/messages/en';
import {
  CreatePersonalTokenForm, defaultPersonalTokenScopes, personalTokenMcpConfig, personalTokenResourceId,
  updateTokenDialog, type PersonalTokenResource,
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

function render(resources: PersonalTokenResource[]) {
  const translator = spyOn(i18n, 'useI18n').mockReturnValue({
    t: (key: keyof typeof messages, values: Record<string, string> = {}) =>
      messages[key].replace(/\{\{(\w+)\}\}/g, (match, name) => values[name] ?? match),
    formatError: String,
  } as unknown as ReturnType<typeof i18n.useI18n>);
  try {
    return renderToStaticMarkup(<CreatePersonalTokenForm resources={resources} email={email}
      onClose={() => {}} createToken={async () => {}} />);
  } finally {
    translator.mockRestore();
  }
}

test('one resource is selected automatically and its only scope starts checked', () => {
  expect(personalTokenResourceId([opaque])).toBe(opaque.id);
  expect(defaultPersonalTokenScopes(opaque)).toEqual(['sample.read']);
  const markup = render([opaque]);
  expect(markup).toContain(opaque.uri);
  expect(markup).not.toContain('<select');
  expect(markup).toMatch(/<input[^>]*type="checkbox"[^>]*checked/);
  expect(markup).toMatch(/aria-checked="true"[^>]*>7 days/);
});

test('multiple resources require a choice and multiple scopes default to none', () => {
  expect(personalTokenResourceId([opaque, jwt])).toBe('');
  expect(personalTokenResourceId([opaque, jwt], jwt.id)).toBe(jwt.id);
  expect(defaultPersonalTokenScopes(jwt)).toEqual([]);
  const unselected = render([opaque, jwt]);
  expect(unselected).toContain('<select');
  expect(unselected).not.toContain('type="checkbox"');
  const selected = render([jwt]);
  expect(selected).toContain('sample.read');
  expect(selected).toContain('sample.summary');
  expect(selected).not.toMatch(/<input[^>]*type="checkbox"[^>]*checked/);
  expect(selected).toContain(messages.selectAtLeastOneScope);
});

test('opaque issuance omits signed-token disclosures', () => {
  const markup = render([opaque]);
  expect(markup).not.toContain('JWKS');
  expect(markup).not.toContain(email);
});

test('signed issuance discloses email and JWKS caching', () => {
  const markup = render([jwt]);
  expect(markup).toContain(email);
  expect(markup).toContain(jwt.name);
  expect(markup).toContain(messages.personalTokenJwtCacheNotice);
});

test('signed issuance with email disabled discloses JWKS caching only', () => {
  const markup = render([{ ...jwt, jwt_include_email: false }]);
  expect(markup).toContain(messages.personalTokenJwtCacheNotice);
  expect(markup).not.toContain(email);
});

test('one-time delivery generates MCP JSON with the resource URL and authorization header', () => {
  expect(JSON.parse(personalTokenMcpConfig(issued))).toEqual({
    mcpServers: { 'sample-api': { url: opaque.uri, headers: { Authorization: 'Bearer synthetic-token' } } },
  });
});

test('closing one-time delivery clears the token before reopening', () => {
  const create = updateTokenDialog(null, { type: 'open', openId: 1 });
  const delivery = updateTokenDialog(create, { type: 'issued', openId: 1, issued });
  expect(delivery).toEqual({ kind: 'issued', issued });
  const closed = updateTokenDialog(delivery, { type: 'close' });
  expect(closed).toBeNull();
  expect(updateTokenDialog(closed, { type: 'open', openId: 2 })).toEqual({ kind: 'creating', openId: 2 });
});

test('closing while issuance is pending discards the late token', () => {
  const create = updateTokenDialog(null, { type: 'open', openId: 1 });
  const closed = updateTokenDialog(create, { type: 'close' });
  expect(updateTokenDialog(closed, { type: 'issued', openId: 1, issued })).toBeNull();
});

test('reopening discards the first response and accepts the second', () => {
  const first = updateTokenDialog(null, { type: 'open', openId: 1 });
  const closed = updateTokenDialog(first, { type: 'close' });
  const second = updateTokenDialog(closed, { type: 'open', openId: 2 });
  expect(updateTokenDialog(second, { type: 'issued', openId: 1, issued })).toBe(second);
  expect(updateTokenDialog(second, { type: 'issued', openId: 2, issued })).toEqual({ kind: 'issued', issued });
});
