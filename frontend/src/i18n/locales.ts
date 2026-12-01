import type { MessageCatalog } from './types';
import en from './messages/en';
import zhCN from './messages/zh-CN';

export const SUPPORTED_LOCALES = [
  { code: 'en', htmlLang: 'en', nativeName: 'English', shortLabel: 'EN', dir: 'ltr', script: 'Latn', messages: en },
  { code: 'zh-CN', htmlLang: 'zh-CN', nativeName: '简体中文', shortLabel: '简中', dir: 'ltr', script: 'Hans', messages: zhCN },
] as const satisfies readonly {
  code: string;
  htmlLang: string;
  nativeName: string;
  shortLabel: string;
  dir: 'ltr' | 'rtl';
  script: string;
  messages: MessageCatalog;
}[];

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]['code'];
export type LocalePreference = LocaleCode | 'system';
export const DEFAULT_LOCALE: LocaleCode = 'en';
export const LANGUAGE_STORAGE_KEY = 'signstead-language';

export function localeDetails(code: LocaleCode) {
  return SUPPORTED_LOCALES.find(locale => locale.code === code) ?? SUPPORTED_LOCALES[0];
}
