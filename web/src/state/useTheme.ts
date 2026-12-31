/**
 * Theme state: "dark" or "light", persisted in localStorage and mirrored
 * onto <html data-theme> so the stylesheet's light-token override takes
 * effect. The same shape as the tkinter app's set_dark_mode(): flip, persist,
 * and let everything reading the palette repaint.
 */
import { useCallback, useEffect, useState } from "react";

export type Theme = "dark" | "light";

const THEME_STORAGE_KEY = "stegolinopy.theme";

export function useTheme(): { theme: Theme; toggle: () => void } {
  const [theme, setTheme] = useState<Theme>(() =>
    localStorage.getItem(THEME_STORAGE_KEY) === "light" ? "light" : "dark",
  );

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const toggle = useCallback(() => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    localStorage.setItem(THEME_STORAGE_KEY, next);
    setTheme(next);
  }, [theme]);

  return { theme, toggle };
}