import { expect, spyOn, test } from 'bun:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ScopeEditor, scopeIssue, validScopes } from '../src/applications';
import * as i18n from '../src/i18n/context';

const row = (scope: string, description = 'Read notes') => ({ scope, description });

test('scope issues distinguish syntax, reserved names, and later duplicates', () => {
  expect(scopeIssue('', [row('')], 0)).toBeUndefined();
  for (const scope of [' notes:read', 'notes:read ', 'notes:read\n', 'notes/read', '笔记', 'a'.repeat(65)]) {
    expect(scopeIssue(scope, [row(scope)], 0)).toBe('invalid');
  }
  for (const scope of ['openid', 'profile', 'email', 'offline_access']) {
    expect(scopeIssue(scope, [row(scope)], 0)).toBe('reserved');
  }
  const rows = [row('Notes:read._-'), row('Notes:read._-'), row('notes:read._-')];
  expect(scopeIssue(rows[0].scope, rows, 0)).toBeUndefined();
  expect(scopeIssue(rows[1].scope, rows, 1)).toBe('duplicate');
  expect(scopeIssue(rows[2].scope, rows, 2)).toBeUndefined();
  expect(validScopes(rows)).toBe(false);
});

test('scope lists enforce count, scope length, and trimmed description rules', () => {
  const rows = Array.from({ length: 24 }, (_, index) => row('notes:' + index));
  expect(validScopes(rows)).toBe(true);
  expect(validScopes([...rows, row('extra')])).toBe(false);
  expect(validScopes([])).toBe(false);
  expect(validScopes([row('')])).toBe(false);
  expect(validScopes([row('a'.repeat(64), ' ' + '📝'.repeat(100) + ' ')])).toBe(true);
  expect(validScopes([row('notes:read', '📝'.repeat(101))])).toBe(false);
  expect(validScopes([row('notes:read', '   ')])).toBe(false);
  expect(validScopes([row('notes:read', 'Read\nnotes')])).toBe(false);
});

test('the description input leaves Unicode length validation to validScopes', () => {
  const translator = spyOn(i18n, 'useI18n').mockReturnValue({
    t: (key: string) => key === 'description' ? 'Description' : key,
  } as ReturnType<typeof i18n.useI18n>);
  try {
    const entries = [row('notes:read', '📝'.repeat(100))];
    const markup = renderToStaticMarkup(createElement(ScopeEditor, { entries, onChange: () => {} }));
    const description = markup.match(/>Description<\/span>(<input[^>]*>)/)?.[1];
    expect(description).toContain('📝'.repeat(100));
    expect(description).not.toMatch(/maxlength=/i);
    expect(validScopes(entries)).toBe(true);
    expect(validScopes([row('notes:read', '📝'.repeat(101))])).toBe(false);
  } finally {
    translator.mockRestore();
  }
});
