import Link from 'next/link';
import { APP_NAME, CRYPTO_FORMAT_VERSION } from '@aegis/shared';
import { ThemeToggle } from '@/components/ui/ThemeToggle';

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-4 py-12 sm:px-6 sm:py-16">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/90 p-6 shadow-xl sm:p-8">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
            Zero-Knowledge Architecture • Format v{CRYPTO_FORMAT_VERSION}
          </div>
          <ThemeToggle />
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">{APP_NAME}</h1>
        <p className="mt-3 text-slate-300">
          Password manager edukatif dengan enkripsi sisi klien. Master password dan kunci enkripsi
          vault tidak pernah meninggalkan browser.
        </p>

        <div className="mt-6 flex flex-wrap gap-3">
          <Link
            href="/login"
            className="rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-400"
          >
            Masuk ke Vault
          </Link>
          <Link
            href="/register"
            className="rounded-lg border border-slate-700 bg-slate-800 px-5 py-2.5 text-sm font-semibold text-slate-100 transition hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
          >
            Buat Akun Baru
          </Link>
        </div>

        <div
          role="note"
          className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200"
        >
          <strong className="font-semibold">Disclaimer:</strong> Proyek ini dibuat untuk tujuan
          edukasi dan portofolio, belum diaudit keamanannya secara profesional. Jangan gunakan untuk
          menyimpan kredensial penting atau sensitif.
        </div>
      </div>
    </main>
  );
}
