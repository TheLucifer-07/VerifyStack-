import { Sun, Moon } from "lucide-react";
import { useState } from "react";
const root = document.documentElement;
try {
  root.dataset.theme = localStorage.theme;
} catch {
  /* storage unavailable */
}
if (!["dark", "light"].includes(root.dataset.theme))
  root.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
export function ThemeToggle() {
  const [dark, set] = useState(root.dataset.theme === "dark");
  return (
    <button
      aria-label="Dark mode"
      aria-pressed={dark}
      onClick={() => {
        root.dataset.theme = dark ? "light" : "dark";
        set(!dark);
        try {
          localStorage.theme = root.dataset.theme;
        } catch {
          /* session only */
        }
      }}
    >
      {dark ? <Sun size={19} /> : <Moon size={19} />}
    </button>
  );
}
