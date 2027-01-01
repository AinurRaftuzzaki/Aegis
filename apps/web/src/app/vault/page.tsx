'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useVaultSession } from '@/lib/vault-session';

export default function VaultPage() {
  const router = useRouter();
  const { user, isUnlocked, lock, logout } = useVaultSession();

  async function handleLogout() {
    await logout();
    router.push('/login');
  }

  if (!isUnlocked || !user) {
    return (
      <main className="mx-auto flex min-h-screen max-w-lg flex-col justify-center px-6 py-12">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center shadow-xl">
          <h1 className="text-xl font-bold text-white">Vault Terkunci</h1>
          <p className="mt-2 text-sm text-slate-400">
            Kunci enkripsi hanya disimpan di memori saat vault terbuka. Silakan masuk kembali untuk
            menurunkan kunci dari master password Anda.
          </p>
          <div className="mt-6 flex justify-center gap-3">
            <Link
              href="/login"
              className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Masuk
            </Link>
            <Link
              href="/"
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-semibold text-slate-200 hover:bg-slate-700"
            >
              Beranda
            </Link>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main className="mx-auto max-w-4xl px-6 py-10">
      <header className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div>
          <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
            Vault Terbuka (Kunci di Memori)
          </span>
          <h1 className="mt-2 text-xl font-bold text-white">{user.email}</h1>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={lock}
            className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
          >
            Kunci Vault
          </button>
          <button
            type="button"
            onClick={handleLogout}
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm font-medium text-rose-200 hover:bg-rose-500/20"
          >
            Keluar
          </button>
        </div>
      </header>

      <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/50 p-8 text-center">
        <p className="text-sm text-slate-300">
          Alur autentikasi zero-knowledge aktif. Sinkronisasi vault terenkripsi dan manajemen entri
          akan ditambahkan pada Fase 7 dan Fase 8.
        </p>
      </section>
    </main>
  );
}
