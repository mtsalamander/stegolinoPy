/**
 * The theme toggle: a sun/moon button in the brand bar. Its accessible name
 * is the theme it will switch *to*, so the button always names the action.
 */
import { useI18n } from "../i18n";
import { useTheme } from "../state/useTheme";

export function ThemeToggle() {
  const { theme, toggle } = useTheme();
  const { t } = useI18n();
  const toLight = theme === "dark";
  return (
    <button
      type="button"
      id="theme-toggle"
      aria-label={toLight ? t("web_theme_light") : t("web_theme_dark")}
      className="rounded-md border border-edge px-2 py-1 text-sm leading-none text-muted hover:border-accent hover:text-accent-bright"
      onClick={toggle}
    >
      {toLight ? "☀" : "☾"}
    </button>
  );
}