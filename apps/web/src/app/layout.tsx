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
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        <VaultSessionProvider>{children}</VaultSessionProvider>
      </body>
    </html>
  );
}
