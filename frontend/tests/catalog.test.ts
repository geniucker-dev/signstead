import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
import en from '../src/i18n/messages/en';
import zh from '../src/i18n/messages/zh-CN';

test('English and Simplified Chinese catalogs cover the same messages', () => {
  expect(Object.keys(zh).sort()).toEqual(Object.keys(en).sort());
  expect(zh.applications).toBe('应用');
  expect(zh.apiResources).toBe('API 资源');
  expect(zh.createResourceFirst).toBe('先创建 API 资源');
});

test('each catalog key is referenced by application code', () => {
  const frontend = new URL('../src/', import.meta.url);
  const backend = new URL('../../src/', import.meta.url);
  const frontendStrings = new Set<string>();
  const backendCodes = new Set<string>();

  for (const path of new Bun.Glob('**/*.{ts,tsx}').scanSync({ cwd: frontend.pathname })) {
    if (path.startsWith('i18n/messages/')) continue;
    const source = ts.createSourceFile(path, readFileSync(new URL(path, frontend), 'utf8'), ts.ScriptTarget.Latest);
    const visit = (node: ts.Node) => {
      if (ts.isStringLiteralLike(node)) frontendStrings.add(node.text);
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  for (const path of new Bun.Glob('**/*.rs').scanSync({ cwd: backend.pathname })) {
    if (path.endsWith('_tests.rs')) continue;
    const source = readFileSync(new URL(path, backend), 'utf8');
    for (const [, code] of source.matchAll(/"([a-z][a-z_0-9]*)"/g)) backendCodes.add(code);
  }

  const unused = Object.keys(en).filter(key =>
    !frontendStrings.has(key) && !(key.startsWith('error.') && (backendCodes.has(key.slice(6)) || frontendStrings.has(key.slice(6)))));
  expect(unused.sort()).toEqual([]);
});
