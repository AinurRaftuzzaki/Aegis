'use client';

import { useEffect, useState } from 'react';

export function ThemeToggle() {
  const [isDark, setIsDark] = useState(true);

  useEffect(() => {
    const root = document.documentElement;
    setIsDark(root.classList.contains('dark'));
  }, []);

  function toggleTheme() {
    const root = document.documentElement;
    const nextIsDark = !isDark;
    if (nextIsDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    setIsDark(nextIsDark);
  }

  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={isDark ? 'Aktifkan mode terang' : 'Aktifkan mode gelap'}
      className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
    >
      {isDark ? '☀ Mode Terang' : '🌙 Mode Gelap'}
    </button>
  );
}
