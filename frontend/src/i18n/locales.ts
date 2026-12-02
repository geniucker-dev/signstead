import type { MessageCatalog } from './types';

export const SUPPORTED_LOCALES = [
  { code: 'en', htmlLang: 'en', nativeName: 'English', shortLabel: 'EN', dir: 'ltr', script: 'Latn' },
  { code: 'zh-CN', htmlLang: 'zh-CN', nativeName: '简体中文', shortLabel: '简中', dir: 'ltr', script: 'Hans' },
] as const satisfies readonly {
  code: string;
  htmlLang: string;
  nativeName: string;
  shortLabel: string;
  dir: 'ltr' | 'rtl';
  script: string;
}[];

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]['code'];
export type LocalePreference = LocaleCode | 'system';
export const DEFAULT_LOCALE: LocaleCode = 'en';
export const LANGUAGE_STORAGE_KEY = 'signstead-language';

const loaders = {
  en: () => import('./messages/en'),
  'zh-CN': () => import('./messages/zh-CN'),
} satisfies Record<LocaleCode, () => Promise<{ default: MessageCatalog }>>;

const catalogs = new Map<LocaleCode, Promise<MessageCatalog>>();

export function loadMessages(locale: LocaleCode) {
  const loaded = catalogs.get(locale);
  if (loaded) return loaded;
  const pending = loaders[locale]().then(module => module.default).catch(error => {
    catalogs.delete(locale);
    throw error;
  });
  catalogs.set(locale, pending);
  return pending;
}

export function localeDetails(code: LocaleCode) {
  return SUPPORTED_LOCALES.find(locale => locale.code === code) ?? SUPPORTED_LOCALES[0];
}
