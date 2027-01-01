import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import { VaultSessionProvider } from '@/lib/vault-session';
import './globals.css';

export const metadata: Metadata = {
  title: 'Aegis — Zero-Knowledge Password Manager',
  description:
    'Proyek edukatif password manager dengan arsitektur zero-knowledge. Enkripsi dan dekripsi hanya terjadi di browser.',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="id" className="dark">
      <body className="min-h-screen bg-slate-100 text-slate-900 antialiased dark:bg-slate-950 dark:text-slate-100">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-emerald-600 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
        >
          Langsung ke konten utama
        </a>
        <VaultSessionProvider>
          <div id="main-content">{children}</div>
        </VaultSessionProvider>
      </body>
    </html>
  );
}
