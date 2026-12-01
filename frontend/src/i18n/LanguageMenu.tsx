import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { Icon } from '../shared';
import { useI18n } from './context';
import { SUPPORTED_LOCALES, localeDetails, type LocalePreference } from './locales';

export function LanguageMenu() {
  const { t, locale, preference, systemResolvedLocale, setPreference } = useI18n();
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const wrapper = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const items = useRef<Array<HTMLButtonElement | null>>([]);
  const menuId = useId();
  const current = localeDetails(locale);
  const system = localeDetails(systemResolvedLocale);
  const choices = ['system', ...SUPPORTED_LOCALES.map(option => option.code)] as const;

  useEffect(() => {
    if (!open) return;
    items.current[active]?.focus();
  }, [active, open]);

  useEffect(() => {
    if (!open) return;
    function closeOutside(event: PointerEvent) {
      if (event.target instanceof Node && !wrapper.current?.contains(event.target)) setOpen(false);
    }
    document.addEventListener('pointerdown', closeOutside);
    return () => document.removeEventListener('pointerdown', closeOutside);
  }, [open]);

  function choose(next: LocalePreference) {
    setPreference(next);
    setOpen(false);
    trigger.current?.focus();
  }

  function openAt(index: number) {
    setActive(index);
    setOpen(true);
  }

  function navigate(event: KeyboardEvent<HTMLDivElement>) {
    let index: number;
    switch (event.key) {
      case 'ArrowDown': index = (active + 1) % choices.length; break;
      case 'ArrowUp': index = (active + choices.length - 1) % choices.length; break;
      case 'Home': index = 0; break;
      case 'End': index = choices.length - 1; break;
      case 'Escape':
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        trigger.current?.focus();
        return;
      default: return;
    }
    event.preventDefault();
    setActive(index);
  }

  return (
    <div className="language-menu" ref={wrapper} onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }}>
      <button ref={trigger} type="button" className="btn btn-ghost btn-sm language-menu-trigger"
        aria-label={`${t('language')} · ${current.nativeName}`} aria-haspopup="menu"
        aria-controls={open ? menuId : undefined} aria-expanded={open}
        onClick={() => open ? setOpen(false) : openAt(choices.indexOf(preference))}
        onKeyDown={event => {
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            openAt(event.key === 'ArrowUp' ? choices.length - 1 : 0);
          }
        }}>
        <Icon name="globe" size={16} />
        <span className="language-menu-long" lang={current.htmlLang} dir={current.dir}>{current.nativeName}</span>
        <span className="language-menu-short" lang={current.htmlLang} dir={current.dir}>{current.shortLabel}</span>
        <Icon name="chevron-down" size={14} />
      </button>
      {open && (
        <div id={menuId} role="menu" aria-label={t('language')} className="language-menu-popup" onKeyDown={navigate}>
          {choices.map((choice, index) => {
            const details = choice === 'system' ? undefined : localeDetails(choice);
            return (
              <button type="button" role="menuitemradio" aria-checked={preference === choice} tabIndex={-1}
                className="language-menu-item" key={choice}
                ref={element => { items.current[index] = element; }}
                onFocus={() => setActive(index)} onClick={() => choose(choice)}>
                <span>
                  {details ? <span lang={details.htmlLang} dir={details.dir}>{details.nativeName}</span> : (
                    <>{t('followSystem')}<small>{t('autoLanguage', { language: system.nativeName })}</small></>
                  )}
                </span>
                {preference === choice && <Icon name="check" size={16} />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
