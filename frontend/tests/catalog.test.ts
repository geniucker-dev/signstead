import { expect, test } from 'bun:test';
import en from '../src/i18n/messages/en';
import zh from '../src/i18n/messages/zh-CN';

test('English and Simplified Chinese catalogs cover the same messages', () => {
  expect(Object.keys(zh).sort()).toEqual(Object.keys(en).sort());
  expect(zh.applications).toBe('应用');
  expect(zh.apiResources).toBe('API 资源');
  expect(zh.createResourceFirst).toBe('先创建 API 资源');
});
