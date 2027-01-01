'use client';

import { useState, type FormEvent } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ApiError, fetchKdfParams, loginUser } from '@/lib/api-client';
import { deriveKeys, fromBase64Url } from '@/lib/crypto';
import { useVaultSession } from '@/lib/vault-session';

export default function LoginPage() {
  const router = useRouter();
  const { setUnlockedSession } = useVaultSession();

  const [email, setEmail] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setIsSubmitting(true);

    try {
      setStatusMessage('Mengambil parameter KDF...');
      const kdf = await fetchKdfParams(email);

      setStatusMessage('Menurunkan kunci dengan Argon2id + HKDF di browser...');
      const salt = fromBase64Url(kdf.kdfSalt);
      const { encryptionKey, authKey } = await deriveKeys(masterPassword, salt, kdf.kdfParams);

      setStatusMessage('Memverifikasi kunci autentikasi ke server...');
      const response = await loginUser({ email, kAuth: authKey });

      setUnlockedSession({ id: response.user.id, email: response.user.email }, encryptionKey);
      setMasterPassword('');
      router.push('/vault');
    } catch (error) {
      if (error instanceof ApiError) {
        setErrorMessage(error.message);
      } else {
        setErrorMessage('Gagal masuk. Periksa koneksi dan coba lagi.');
      }
    } finally {
      setIsSubmitting(false);
      setStatusMessage(null);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-6 py-12">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 shadow-xl">
        <Link href="/" className="text-xs font-medium text-emerald-400 hover:text-emerald-300">
          ← Kembali ke Beranda
        </Link>
        <h1 className="mt-3 text-2xl font-bold text-white">Masuk ke Aegis</h1>
        <p className="mt-1 text-sm text-slate-400">
          Kunci enkripsi vault diturunkan di browser dan hanya disimpan di memori.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-sm font-medium text-slate-200">
              Email
            </label>
            <input
              id="login-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
              placeholder="nama@contoh.com"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-sm font-medium text-slate-200">
              Master Password
            </label>
            <div className="relative mt-1">
              <input
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete="current-password"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-20 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                placeholder="Masukkan master password"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded px-2 py-1 text-xs text-slate-400 hover:text-slate-200"
              >
                {showPassword ? 'Sembunyi' : 'Lihat'}
              </button>
            </div>
          </div>

          {statusMessage && (
            <p aria-live="polite" className="text-xs text-emerald-300">
              {statusMessage}
            </p>
          )}

          {errorMessage && (
            <p
              role="alert"
              className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200"
            >
              {errorMessage}
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="w-full rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? 'Memproses...' : 'Buka Vault'}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-400">
          Belum punya akun?{' '}
          <Link href="/register" className="font-medium text-emerald-400 hover:text-emerald-300">
            Daftar di sini
          </Link>
        </p>
      </div>
    </main>
  );
}
