'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { ar } from './ar';
import { en } from './en';
import type { Dictionary, Dir, Lang } from './types';

export type { AppTab, Dictionary, Dir, Lang } from './types';
export { en, ar };

export const I18N_STORAGE_KEY = 'aegis-lang';

export type I18nContextValue = {
  lang: Lang;
  dir: Dir;
  t: Dictionary;
  setLang: (lang: Lang) => void;
};

export function dirForLang(lang: Lang): Dir {
  return lang === 'ar' ? 'rtl' : 'ltr';
}

export function getDictionary(lang: Lang): Dictionary {
  return lang === 'ar' ? ar : en;
}

function applyDocumentLanguage(lang: Lang): void {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = lang;
  document.documentElement.dir = dirForLang(lang);
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({
  children,
  initialLang = 'en',
}: {
  children?: React.ReactNode;
  initialLang?: Lang;
}) {
  const [lang, setLangState] = useState<Lang>(initialLang);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(I18N_STORAGE_KEY);
      if (saved === 'ar' || saved === 'en') {
        setLangState(saved);
        applyDocumentLanguage(saved);
        return;
      }
    } catch {
      // Ignore storage access restrictions.
    }
    const docLang = typeof document !== 'undefined' ? document.documentElement.lang : '';
    if (docLang === 'ar' || docLang === 'en') {
      setLangState(docLang);
      applyDocumentLanguage(docLang);
    }
  }, []);

  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    applyDocumentLanguage(next);
    try {
      localStorage.setItem(I18N_STORAGE_KEY, next);
    } catch {
      // Ignore storage access restrictions.
    }
  }, []);

  return React.createElement(
    I18nContext.Provider,
    {
      value: {
        lang,
        dir: dirForLang(lang),
        t: getDictionary(lang),
        setLang,
      },
    },
    children,
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (ctx) return ctx;

  return {
    lang: 'en',
    dir: 'ltr',
    t: en,
    setLang: (next: Lang) => {
      applyDocumentLanguage(next);
      try {
        localStorage.setItem(I18N_STORAGE_KEY, next);
      } catch {
        // Ignore storage access restrictions.
      }
    },
  };
}
