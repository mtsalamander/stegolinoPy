/**
 * Client-side i18n: the SPA fetches the server's translation tables
 * (/api/i18n, /api/i18n/{lang}) and translates locally — the server's
 * language global never flips. The chosen language persists in
 * localStorage; t(key, params) substitutes {name} placeholders — including
 * {value:.Nf} floats and {value!r} reprs, the two spec forms the tables
 * use — and falls back to the key itself when the table lacks it. has()
 * reports whether the table defines a key; describeApiError renders a
 * failed request's keyed error envelope the same way the GUI would.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { api, ApiError, type LanguageInfo } from "./api";

const LANG_STORAGE_KEY = "stegolinopy.lang";

export type Translate = (
  key: string,
  params?: Record<string, string | number>,
) => string;

interface I18nValue {
  lang: string;
  languages: LanguageInfo[];
  ready: boolean;
  setLang: (lang: string) => void;
  t: Translate;
  has: (key: string) => boolean;
}

const I18nContext = createContext<I18nValue | null>(null);

const PLACEHOLDER = /\{(\w+)(!r)?(?::\.(\d+)f)?\}/g;

function translate(
  table: Record<string, string>,
  key: string,
  params?: Record<string, string | number>,
): string {
  let text = table[key];
  if (text === undefined) {
    return key;
  }
  if (params !== undefined) {
    text = text.replace(PLACEHOLDER, (match: string, name: string, repr: string | undefined, digits: string | undefined) => {
      const value = params[name];
      if (value === undefined) {
        return match;
      }
      if (repr !== undefined) {
        return `'${String(value)}'`;
      }
      if (digits !== undefined && typeof value === "number") {
        return value.toFixed(Number(digits));
      }
      return String(value);
    });
  }
  return text;
}

function initialLanguage(available: readonly string[]): string {
  const stored = localStorage.getItem(LANG_STORAGE_KEY);
  if (stored !== null && available.includes(stored)) {
    return stored;
  }
  const browser = navigator.language.split("-")[0].toLowerCase();
  if (available.includes(browser)) {
    return browser;
  }
  return available.includes("en") ? "en" : (available[0] ?? "en");
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [languages, setLanguages] = useState<LanguageInfo[]>([]);
  const [lang, setLangState] = useState<string>(
    () => localStorage.getItem(LANG_STORAGE_KEY) ?? "en",
  );
  const [table, setTable] = useState<Record<string, string>>({});
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let alive = true;
    api
      .languages()
      .then((res) => {
        if (!alive) {
          return;
        }
        setLanguages(res.languages);
        setLangState(initialLanguage(res.languages.map((l) => l.code)));
      })
      .catch(() => {
        // Server unreachable: keep the stored language; t() falls back to keys.
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    setReady(false);
    api
      .translations(lang)
      .then((res) => {
        if (alive) {
          setTable(res.translations);
        }
      })
      .catch(() => {
        if (alive) {
          setTable({});
        }
      })
      .finally(() => {
        if (alive) {
          setReady(true);
        }
      });
    return () => {
      alive = false;
    };
  }, [lang]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = useCallback((next: string) => {
    localStorage.setItem(LANG_STORAGE_KEY, next);
    setLangState(next);
  }, []);

  const t = useCallback(
    (key: string, params?: Record<string, string | number>) =>
      translate(table, key, params),
    [table],
  );

  const has = useCallback((key: string) => key in table, [table]);

  return (
    <I18nContext.Provider value={{ lang, languages, ready, setLang, t, has }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (ctx === null) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return ctx;
}

export function describeApiError(err: unknown, t: Translate): string {
  if (err instanceof ApiError) {
    if (err.key !== "") {
      const params: Record<string, string | number> = {};
      for (const [name, value] of Object.entries(err.params)) {
        params[name] = typeof value === "number" ? value : String(value);
      }
      return t(err.key, params);
    }
    return err.message;
  }
  return String(err);
}
