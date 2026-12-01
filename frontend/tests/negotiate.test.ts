import { describe, expect, test } from 'bun:test';
import { matchLocaleList, matchSingleLocale, parseBcp47, resolveLocaleState } from '../src/i18n/negotiate';

describe('language tags', () => {
  test('parses language, script and region with extensions', () => {
    expect(parseBcp47('ZH-hANS-sg-u-nu-latn')).toEqual({ language: 'zh', script: 'Hans', region: 'SG' });
    expect(parseBcp47('en-GB-oed')?.region).toBe('GB');
    expect(parseBcp47('x-private')?.language).toBe('und');
  });

  test('rejects malformed tags', () => {
    for (const tag of ['zh_CN', 'en--US', 'en-US-FR', 'en-u', 'fr-u-ca-u-nu', 'en-oxendict-oxendict', 'en<script>', 'x']) {
      expect(parseBcp47(tag)).toBeNull();
    }
  });

  test('distinguishes Chinese scripts and matches in user order', () => {
    for (const tag of ['zh', 'zh-CN', 'zh-SG', 'zh-MY', 'zh-Hans', 'zh-Hans-TW']) {
      expect(matchSingleLocale(tag)).toBe('zh-CN');
    }
    for (const tag of ['zh-TW', 'zh-HK', 'zh-MO', 'zh-Hant', 'zh-Hant-CN']) {
      expect(matchSingleLocale(tag)).toBeNull();
    }
    expect(matchLocaleList(['zh-HK', 'de-DE', 'en-AU', 'zh'])).toBe('en');
    expect(matchLocaleList('ja-JP zh-Hant zh-MY en-GB')).toBe('zh-CN');
  });
});

describe('language preference priority', () => {
  test('respects the stored language, then the URL, then the browser', () => {
    const input = { lang: 'en-GB', uiLocales: 'zh', languages: ['zh-CN'] };
    expect(resolveLocaleState({ ...input, stored: 'zh-CN' })).toEqual({
      locale: 'zh-CN', preference: 'zh-CN', systemResolvedLocale: 'zh-CN',
    });
    expect(resolveLocaleState({ ...input, stored: 'system' }).locale).toBe('en');
    expect(resolveLocaleState({ ...input, lang: 'ko', stored: 'unknown' }).locale).toBe('zh-CN');
    expect(resolveLocaleState({ languages: ['fr', 'zh-SG'] }).locale).toBe('zh-CN');
  });

  test('falls back to English when the browser has no supported language', () => {
    expect(resolveLocaleState({ languages: ['zh-HK', 'fr-CA'] })).toEqual({
      locale: 'en', preference: 'system', systemResolvedLocale: 'en',
    });
    expect(resolveLocaleState({}).locale).toBe('en');
  });
});
