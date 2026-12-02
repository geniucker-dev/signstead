import { createContext, Fragment, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react';
import { LANGUAGE_STORAGE_KEY, loadMessages, localeDetails, type LocaleCode, type LocalePreference } from './locales';
import { resolveLocaleState } from './negotiate';
import type { MessageArguments, MessageCatalog, MessageKey, MessageValue, PluralMessages, Translate } from './types';

type I18n = ReturnType<typeof resolveLocaleState> & {
  t: Translate;
  formatRich: <Key extends MessageKey>(key: Key, ...args: MessageArguments<Key, ReactNode>) => ReactNode;
  formatError: (error: unknown) => string;
  formatDateTime: (value: Date | string | number, options?: Intl.DateTimeFormatOptions) => string;
  formatPlural: (count: number, messages: PluralMessages) => string;
  setPreference: (preference: LocalePreference) => void;
};

const I18nContext = createContext<I18n | null>(null);
const dateFormatters = new Map<string, Intl.DateTimeFormat>();
const dateTimeFields = [
  'weekday', 'year', 'month', 'day', 'dayPeriod', 'hour', 'minute', 'second',
  'fractionalSecondDigits', 'dateStyle', 'timeStyle',
] as const;

function dateFormatter(locale: LocaleCode, options?: Intl.DateTimeFormatOptions) {
  const key = JSON.stringify([locale, Object.entries(options ?? {}).sort(([a], [b]) => a.localeCompare(b))]);
  const cached = dateFormatters.get(key);
  if (cached) return cached;
  // Match Date.prototype.toLocaleString when neither date nor time fields are specified.
  const settings = dateTimeFields.some(field => options?.[field] !== undefined)
    ? options
    : { ...options, year: 'numeric', month: 'numeric', day: 'numeric',
        hour: 'numeric', minute: 'numeric', second: 'numeric' } as const;
  const formatter = new Intl.DateTimeFormat(locale, settings);
  dateFormatters.set(key, formatter);
  return formatter;
}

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

function resolveBrowserLocale(stored: string | null, languages: readonly string[], query: string) {
  const params = new URLSearchParams(query);
  return resolveLocaleState({
    stored, lang: params.get('lang'), uiLocales: params.get('ui_locales'), languages,
  });
}

export function preloadInitialLocale() {
  const { locale } = resolveBrowserLocale(readPreference(), systemLanguages(), location.search);
  void loadMessages(locale).catch(() => {});
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [stored, setStored] = useState(readPreference);
  const [languages, setLanguages] = useState(systemLanguages);
  const [query, setQuery] = useState(() => location.search);
  const [loaded, setLoaded] = useState<{ locale: LocaleCode; messages: MessageCatalog }>();
  const [loadError, setLoadError] = useState<unknown>();

  const state = useMemo(
    () => resolveBrowserLocale(stored, languages, query),
    [stored, languages, query],
  );

  useEffect(() => {
    let current = true;
    setLoadError(undefined);
    void loadMessages(state.locale).then(messages => {
      if (current) setLoaded({ locale: state.locale, messages });
    }).catch(error => {
      if (current) setLoadError(error);
    });
    return () => { current = false; };
  }, [state.locale]);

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

  const context = useMemo<I18n | null>(() => {
    if (!loaded) return null;
    const { locale, messages } = loaded;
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
      locale,
      t,
      formatRich: (key, ...[parameters]) => formatRich(key, parameters),
      formatError(error) {
        const key = error instanceof Error ? `error.${error.message}` : '';
        return Object.hasOwn(messages, key) ? render(key as MessageKey) : t('error.server_error');
      },
      formatDateTime(value, options) {
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? date.toString() : dateFormatter(locale, options).format(date);
      },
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
  }, [loaded, state]);

  const locale = context?.locale;
  useLayoutEffect(() => {
    if (!locale) return;
    const details = localeDetails(locale);
    document.documentElement.lang = details.htmlLang;
    document.documentElement.dir = details.dir;
  }, [locale]);

  if (loadError && !loaded) throw loadError;
  if (!context) return null;
  return <I18nContext.Provider value={context}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const context = useContext(I18nContext);
  if (!context) throw new Error('useI18n requires an I18nProvider');
  return context;
}
