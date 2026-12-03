import { expect, test } from 'bun:test';
import en from '../src/i18n/messages/en';
import zh from '../src/i18n/messages/zh-CN';
import type { Translate } from '../src/i18n/types';
import { clientIdTokenText, type OidcScope } from '../src/mcp_consent';

const client = 'Notes Connector';
const email = 'member@example.test';
const cases: { scopes: OidcScope[]; enClaims: string; zhClaims: string }[] = [
  { scopes: ['openid'], enClaims: 'account identifier', zhClaims: '账号标识' },
  { scopes: ['openid', 'profile'], enClaims: 'account identifier, display name, and username', zhClaims: '账号标识、显示名称和用户名' },
  { scopes: ['openid', 'email'], enClaims: `account identifier and email address (${email})`, zhClaims: `账号标识和邮箱地址（${email}）` },
  {
    scopes: ['openid', 'profile', 'email'],
    enClaims: `account identifier, email address (${email}), display name, and username`,
    zhClaims: `账号标识、邮箱地址（${email}）、显示名称和用户名`,
  },
];

function translator(catalog: typeof en | typeof zh): Translate {
  return (key, ...[parameters]) => catalog[key].replace(/{{(\w+)}}/g, (placeholder, name: string) => {
    const values: Record<string, string | number> | undefined = parameters;
    return String(values?.[name] ?? placeholder);
  });
}

const translateEn = translator(en);
const translateZh = translator(zh);

for (const { scopes, enClaims, zhClaims } of cases) {
  for (const combined of [false, true]) {
    test(`MCP ID token disclosure for ${scopes.join(' ')} (${combined ? 'combined' : 'standalone'})`, () => {
      expect(clientIdTokenText(translateEn, client, email, scopes, combined)).toBe(combined
        ? `An ID token for ${client} includes your ${enClaims}.`
        : `If you allow this connection, ${client} will also receive an ID token with your ${enClaims}.`);
      expect(clientIdTokenText(translateZh, client, email, scopes, combined)).toBe(combined
        ? `签发给 ${client} 的 ID 令牌包含你的${zhClaims}。`
        : `允许此连接后，${client} 还将收到包含你${zhClaims}的 ID 令牌。`);
    });
  }
}
