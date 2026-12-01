import { createContext, Fragment, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { LANGUAGE_STORAGE_KEY, localeDetails, type LocalePreference } from './locales';
import { resolveLocaleState } from './negotiate';
import en from './messages/en';
import type { MessageArguments, MessageKey, MessageValue, PluralMessages, Translate } from './types';

type I18n = ReturnType<typeof resolveLocaleState> & {
  t: Translate;
  formatRich: <Key extends MessageKey>(key: Key, ...args: MessageArguments<Key, ReactNode>) => ReactNode;
  formatError: (error: unknown) => string;
  formatDateTime: (value: Date | string | number, options?: Intl.DateTimeFormatOptions) => string;
  formatPlural: (count: number, messages: PluralMessages) => string;
  setPreference: (preference: LocalePreference) => void;
};

const I18nContext = createContext<I18n | null>(null);

function readPreference() {
  try {
    return localStorage.getItem(LANGUAGE_STORAGE_KEY);
  } catch {
    return null;
  }
}

function systemLanguages(): readonly string[] {
  return navigator.languages?.length ? navigator.languages : [navigator.language];
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [stored, setStored] = useState(readPreference);
  const [languages, setLanguages] = useState(systemLanguages);
  const [query, setQuery] = useState(() => location.search);

  useEffect(() => {
    function storageChanged(event: StorageEvent) {
      if (event.key === LANGUAGE_STORAGE_KEY || event.key === null) setStored(readPreference());
    }
    const languageChanged = () => setLanguages(systemLanguages());
    const urlChanged = () => setQuery(location.search);
    window.addEventListener('storage', storageChanged);
    window.addEventListener('languagechange', languageChanged);
    window.addEventListener('popstate', urlChanged);
    return () => {
      window.removeEventListener('storage', storageChanged);
      window.removeEventListener('languagechange', languageChanged);
      window.removeEventListener('popstate', urlChanged);
    };
  }, []);

  const context = useMemo<I18n>(() => {
    const params = new URLSearchParams(query);
    const state = resolveLocaleState({
      stored, lang: params.get('lang'), uiLocales: params.get('ui_locales'), languages,
    });
    const { locale } = state;
    const { messages } = localeDetails(locale);
    const pluralRules = new Intl.PluralRules(locale);
    const render = (key: MessageKey, parameters?: Record<string, MessageValue>) =>
      messages[key].replace(/{{(\w+)}}/g, (placeholder, name) => String(parameters?.[name] ?? placeholder));
    const t: Translate = (key, ...[parameters]) => render(key, parameters);
    const formatRich = (key: MessageKey, parameters?: Record<string, ReactNode>) =>
      messages[key].split(/{{(\w+)}}/g).map((part, index) =>
        index % 2 === 0 ? part : <Fragment key={index}>{parameters?.[part] ?? `{{${part}}}`}</Fragment>,
      );

    return {
      ...state,
      t,
      formatRich: (key, ...[parameters]) => formatRich(key, parameters),
      formatError(error) {
        const key = error instanceof Error ? `error.${error.message}` : '';
        return Object.hasOwn(en, key) ? render(key as MessageKey) : t('error.server_error');
      },
      formatDateTime: (value, options) => new Date(value).toLocaleString(locale, options),
      formatPlural: (count, keys) => render(keys[pluralRules.select(count)] ?? keys.other, { count }),
      setPreference(preference) {
        try {
          localStorage.setItem(LANGUAGE_STORAGE_KEY, preference);
        } catch {
          // A storage restriction still permits a preference for this page.
        }
        setStored(preference);
      },
    };
  }, [stored, languages, query]);

  useEffect(() => {
    const details = localeDetails(context.locale);
    document.documentElement.lang = details.htmlLang;
    document.documentElement.dir = details.dir;
  }, [context.locale]);

  return <I18nContext.Provider value={context}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const context = useContext(I18nContext);
  if (!context) throw new Error('useI18n requires an I18nProvider');
  return context;
}
