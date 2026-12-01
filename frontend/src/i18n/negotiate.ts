import { DEFAULT_LOCALE, SUPPORTED_LOCALES, type LocaleCode, type LocalePreference } from './locales';

export type LanguageTag = { language: string; script?: string; region?: string };

const grandfathered: Readonly<Record<string, string>> = {
  'art-lojban': 'jbo', 'cel-gaulish': 'xtg', 'en-gb-oed': 'en-GB-oxendict',
  'i-ami': 'ami', 'i-bnn': 'bnn', 'i-default': 'en-x-i-default', 'i-enochian': 'und-x-i-enochian',
  'i-hak': 'hak', 'i-klingon': 'tlh', 'i-lux': 'lb', 'i-mingo': 'see', 'i-navajo': 'nv',
  'i-pwn': 'pwn', 'i-tao': 'tao', 'i-tay': 'tay', 'i-tsu': 'tsu', 'no-bok': 'nb', 'no-nyn': 'nn',
  'sgn-be-fr': 'sfb', 'sgn-be-nl': 'vgt', 'sgn-ch-de': 'sgg', 'zh-guoyu': 'cmn',
  'zh-hakka': 'hak', 'zh-min': 'nan-x-zh-min', 'zh-min-nan': 'nan', 'zh-xiang': 'hsn',
};

export function parseBcp47(raw: string): LanguageTag | null {
  const input = raw.trim();
  if (input.length > 255 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/i.test(input)) return null;
  const tag = (grandfathered[input.toLowerCase()] ?? input).toLowerCase();
  if (/^x(?:-[a-z0-9]{1,8})+$/.test(tag)) return { language: 'und' };
  const match = /^(?<language>[a-z]{2,8})(?<extended>(?:-[a-z]{3}){0,3})(?:-(?<script>[a-z]{4}))?(?:-(?<region>[a-z]{2}|\d{3}))?(?<variants>(?:-(?:[a-z0-9]{5,8}|\d[a-z0-9]{3}))*)(?<extensions>(?:-[0-9a-wy-z](?:-[a-z0-9]{2,8})+)*)(?:-x(?:-[a-z0-9]{1,8})+)?$/.exec(tag);
  if (!match?.groups) return null;
  const { language, extended, script, region, variants, extensions } = match.groups;
  if (extended && language.length > 3) return null;
  const variantList = variants.split('-').slice(1);
  const singletons = extensions.split('-').filter(part => part.length === 1);
  if (new Set(variantList).size !== variantList.length || new Set(singletons).size !== singletons.length) return null;
  return {
    language,
    script: script ? script[0].toUpperCase() + script.slice(1) : undefined,
    region: region?.toUpperCase(),
  };
}

export function matchSingleLocale(raw: string): LocaleCode | null {
  const requested = parseBcp47(raw);
  if (!requested) return null;
  const { language, region } = requested;
  const script = requested.script ?? (language === 'zh'
    ? (region && ['TW', 'HK', 'MO'].includes(region) ? 'Hant' : 'Hans')
    : undefined);
  const candidates = SUPPORTED_LOCALES.filter(entry =>
    parseBcp47(entry.code)?.language === language && (!script || entry.script === script));
  return candidates.find(entry => parseBcp47(entry.code)?.region === region)?.code
    ?? candidates[0]?.code
    ?? null;
}

export function matchLocaleList(raw: string | readonly string[] | null | undefined): LocaleCode | null {
  const entries = typeof raw === 'string' ? raw.split(/\s+/) : raw ?? [];
  for (const entry of entries) {
    const matched = matchSingleLocale(entry);
    if (matched) return matched;
  }
  return null;
}

export function resolveLocaleState({
  stored, lang, uiLocales, languages,
}: { stored?: string | null; lang?: string | null; uiLocales?: string | null; languages?: readonly string[] }) {
  const preference: LocalePreference = SUPPORTED_LOCALES.find(entry => entry.code === stored)?.code ?? 'system';
  const systemResolvedLocale = matchLocaleList(languages) ?? DEFAULT_LOCALE;
  const locale = preference !== 'system' ? preference : matchLocaleList(lang) ?? matchLocaleList(uiLocales) ?? systemResolvedLocale;
  return { locale, preference, systemResolvedLocale };
}
