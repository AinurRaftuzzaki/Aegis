'use client';

import { useState, type FormEvent } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { CRYPTO_FORMAT_VERSION, DEFAULT_ARGON2ID_PARAMS } from '@aegis/shared';
import { ApiError, registerUser } from '@/lib/api-client';
import { deriveKeys, encryptVault, generateSalt, toBase64Url } from '@/lib/crypto';
import { useVaultSession } from '@/lib/vault-session';
import { PasswordStrengthMeter } from '@/components/security/PasswordStrengthMeter';

export default function RegisterPage() {
  const router = useRouter();
  const { setUnlockedSession } = useVaultSession();

  const [email, setEmail] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (masterPassword.length < 12) {
      setErrorMessage('Master password minimal 12 karakter untuk keamanan dasar.');
      return;
    }
    if (masterPassword !== confirmPassword) {
      setErrorMessage('Konfirmasi master password tidak cocok.');
      return;
    }

    setIsSubmitting(true);
    try {
      setStatusMessage('Menurunkan kunci dengan Argon2id + HKDF di browser...');
      const salt = generateSalt();
      const kdfParams = { ...DEFAULT_ARGON2ID_PARAMS };
      const { encryptionKey, authKey } = await deriveKeys(masterPassword, salt, kdfParams);

      setStatusMessage('Mengenkripsi vault awal dengan AES-256-GCM...');
      const initialVault = await encryptVault(
        {
          version: CRYPTO_FORMAT_VERSION,
          updatedAt: new Date().toISOString(),
          entries: [],
        },
        encryptionKey,
      );

      setStatusMessage('Mendaftarkan akun ke server...');
      const response = await registerUser({
        email,
        kdfAlg: 'argon2id',
        kdfSalt: toBase64Url(salt),
        kdfParams,
        kAuth: authKey,
        initialVault,
      });

      setUnlockedSession({ id: response.user.id, email: response.user.email }, encryptionKey);
      setMasterPassword('');
      setConfirmPassword('');
      router.push('/vault');
    } catch (error) {
      if (error instanceof ApiError) {
        setErrorMessage(error.message);
      } else {
        setErrorMessage('Gagal melakukan registrasi. Silakan coba lagi.');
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
        <h1 className="mt-3 text-2xl font-bold text-white">Buat Akun Aegis</h1>
        <p className="mt-1 text-sm text-slate-400">
          Seluruh derivasi kunci dan enkripsi vault dilakukan di browser Anda.
        </p>

        <div
          role="note"
          className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200"
        >
          <strong>Peringatan Zero-Knowledge:</strong> Master password tidak pernah dikirim ke
          server. Jika Anda lupa master password, data vault tidak dapat dipulihkan.
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label htmlFor="register-email" className="block text-sm font-medium text-slate-200">
              Email
            </label>
            <input
              id="register-email"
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
            <label htmlFor="register-password" className="block text-sm font-medium text-slate-200">
              Master Password
            </label>
            <div className="relative mt-1">
              <input
                id="register-password"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={12}
                autoComplete="new-password"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-20 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                placeholder="Minimal 12 karakter"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded px-2 py-1 text-xs text-slate-400 hover:text-slate-200"
              >
                {showPassword ? 'Sembunyi' : 'Lihat'}
              </button>
            </div>
            <PasswordStrengthMeter password={masterPassword} />
          </div>

          <div>
            <label htmlFor="register-confirm" className="block text-sm font-medium text-slate-200">
              Konfirmasi Master Password
            </label>
            <input
              id="register-confirm"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={12}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
              placeholder="Ulangi master password"
            />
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
            {isSubmitting ? 'Memproses...' : 'Daftar & Buat Vault'}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-400">
          Sudah punya akun?{' '}
          <Link href="/login" className="font-medium text-emerald-400 hover:text-emerald-300">
            Masuk di sini
          </Link>
        </p>
      </div>
    </main>
  );
}
