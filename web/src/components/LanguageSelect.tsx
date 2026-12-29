/**
 * The language picker: a native select over the server's language list,
 * driven by the i18n context (the choice persists to localStorage).
 */
import { useI18n } from "../i18n";

export function LanguageSelect() {
  const { lang, languages, setLang, t } = useI18n();
  const options = languages.some((l) => l.code === lang)
    ? languages
    : [{ code: lang, name: lang }, ...languages];
  return (
    <label className="flex items-center gap-2 text-sm text-muted">
      <span>{t("language_label")}</span>
      <select
        className="rounded-md border border-edge bg-canvas px-2 py-1 text-ink focus:border-accent focus:outline-none"
        value={lang}
        onChange={(event) => setLang(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.code} value={option.code}>
            {option.name}
          </option>
        ))}
      </select>
    </label>
  );
}
