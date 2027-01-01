import { APP_NAME, CRYPTO_FORMAT_VERSION } from '@aegis/shared';

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-16">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 shadow-xl">
        <div className="mb-4 inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          Zero-Knowledge Architecture • Format v{CRYPTO_FORMAT_VERSION}
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">{APP_NAME}</h1>
        <p className="mt-3 text-slate-300">
          Password manager edukatif dengan enkripsi sisi klien. Master password dan kunci enkripsi
          vault tidak pernah meninggalkan browser.
        </p>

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
