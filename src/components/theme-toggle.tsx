'use client';

// 1. Imports
import { useEffect, useState } from 'react';
import { Moon, Sun } from 'lucide-react';
import { useI18n } from '@/lib/i18n';

// 2. Config / Constants
const STORAGE_KEY = 'aegis-theme';

// 3. Types
type ThemeMode = 'light' | 'dark';

// 4. Helpers / Hooks
function resolveInitialTheme(): ThemeMode {
  if (typeof document === 'undefined') return 'light';
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

// 5. Sub-components
function ThemeIcon({ theme }: { theme: ThemeMode }) {
  return theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />;
}

// 6. Main Component
export default function ThemeToggle() {
  const [theme, setTheme] = useState<ThemeMode>('light');
  const { t } = useI18n();

  useEffect(() => {
    setTheme(resolveInitialTheme());
  }, []);

  function toggleTheme() {
    const next: ThemeMode = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    setTheme(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage access errors.
    }
  }

  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={toggleTheme}
      aria-label={theme === 'dark' ? t.theme.toLight : t.theme.toDark}
      title={t.theme.toggleTitle}
    >
      <ThemeIcon theme={theme} />
      <span>{theme === 'dark' ? t.theme.lightLabel : t.theme.darkLabel}</span>
    </button>
  );
}
