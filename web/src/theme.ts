export const THEME_KEY = "sovra:theme";
export const COLOR_SCHEME_QUERY = "(prefers-color-scheme: dark)";

export type ThemePreference = "system" | "light" | "dark";

export function parseTheme(value: string | null): ThemePreference {
  return value === "light" || value === "dark" ? value : "system";
}

export function readTheme(): ThemePreference {
  try {
    return parseTheme(window.localStorage.getItem(THEME_KEY));
  } catch {
    return "system";
  }
}

export function saveTheme(theme: ThemePreference): void {
  try {
    if (theme === "system") {
      window.localStorage.removeItem(THEME_KEY);
    } else {
      window.localStorage.setItem(THEME_KEY, theme);
    }
  } catch {
    // The current tab can still apply a preference when storage is unavailable.
  }
}

export function applyTheme(theme: ThemePreference, systemDark: boolean): void {
  document.documentElement.classList.toggle(
    "dk",
    theme === "dark" || (theme === "system" && systemDark),
  );
}
