'use client';

import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { CRYPTO_FORMAT_VERSION, DEFAULT_ARGON2ID_PARAMS, type VaultEntry } from '@aegis/shared';
import {
  ApiError,
  changeMasterPassword,
  fetchKdfParams,
  fetchSessions,
  logoutAllDevices,
  type SessionInfo,
} from '@/lib/api-client';
import {
  deriveKeys,
  encryptVault,
  exportEncryptedBackup,
  fromBase64Url,
  generateSalt,
  importEncryptedBackup,
  toBase64Url,
} from '@/lib/crypto';
import { PasswordStrengthMeter } from '@/components/security/PasswordStrengthMeter';

interface SecuritySettingsModalProps {
  isOpen: boolean;
  userEmail: string;
  entries: VaultEntry[];
  vaultVersion: number;
  onClose: () => void;
  onMasterPasswordChanged: (newEncryptionKey: CryptoKey, newVaultVersion: number) => void;
  onImportEntries: (importedEntries: VaultEntry[]) => Promise<void>;
  onLoggedOutAll: () => void;
}

export function SecuritySettingsModal({
  isOpen,
  userEmail,
  entries,
  vaultVersion,
  onClose,
  onMasterPasswordChanged,
  onImportEntries,
  onLoggedOutAll,
}: SecuritySettingsModalProps) {
  const [tab, setTab] = useState<'password' | 'backup' | 'sessions'>('password');
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Change Master Password state
  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmNewPw, setConfirmNewPw] = useState('');

  // Backup state
  const [backupPw, setBackupPw] = useState('');
  const [importFileText, setImportFileText] = useState('');
  const [importPw, setImportPw] = useState('');

  // Sessions state
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const res = await fetchSessions();
      setSessions(res.sessions);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal memuat daftar sesi.');
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    setError(null);
    setStatus(null);
    if (tab === 'sessions') {
      void loadSessions();
    }
  }, [isOpen, tab, loadSessions]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, busy, onClose]);

  if (!isOpen) return null;

  async function handleChangeMasterPassword(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setStatus(null);

    if (newPw.length < 12) {
      setError('Master password baru minimal 12 karakter.');
      return;
    }
    if (newPw !== confirmNewPw) {
      setError('Konfirmasi master password baru tidak cocok.');
      return;
    }

    setBusy(true);
    try {
      setStatus('Memverifikasi master password saat ini...');
      const currentKdf = await fetchKdfParams(userEmail);
      const { authKey: currentKAuth } = await deriveKeys(
        currentPw,
        fromBase64Url(currentKdf.kdfSalt),
        currentKdf.kdfParams,
      );

      setStatus('Menurunkan kunci baru & mengenkripsi ulang seluruh vault...');
      const newSalt = generateSalt();
      const newKdfParams = { ...DEFAULT_ARGON2ID_PARAMS };
      const { encryptionKey: newEncryptionKey, authKey: newKAuth } = await deriveKeys(
        newPw,
        newSalt,
        newKdfParams,
      );

      const newEncryptedVault = await encryptVault(
        {
          version: CRYPTO_FORMAT_VERSION,
          updatedAt: new Date().toISOString(),
          entries,
        },
        newEncryptionKey,
      );

      const res = await changeMasterPassword({
        currentKAuth,
        newKdfSalt: toBase64Url(newSalt),
        newKdfParams,
        newKAuth,
        expectedVaultVersion: vaultVersion,
        newEncryptedVault,
      });

      onMasterPasswordChanged(newEncryptionKey, res.vaultVersion);
      setCurrentPw('');
      setNewPw('');
      setConfirmNewPw('');
      setStatus('Master password berhasil diganti dan seluruh vault telah dienkripsi ulang.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Gagal mengganti master password.');
    } finally {
      setBusy(false);
    }
  }

  async function handleExportBackup(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setStatus(null);
    if (backupPw.length < 8) {
      setError('Password cadangan minimal 8 karakter.');
      return;
    }

    setBusy(true);
    try {
      const backup = await exportEncryptedBackup(entries, backupPw);
      const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `aegis-backup-${new Date().toISOString().slice(0, 10)}.aegis.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setBackupPw('');
      setStatus('Cadangan terenkripsi berhasil diekspor.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal mengekspor cadangan.');
    } finally {
      setBusy(false);
    }
  }

  async function handleImportBackup(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setStatus(null);
    if (!importFileText) {
      setError('Pilih file cadangan .aegis.json terlebih dahulu.');
      return;
    }

    setBusy(true);
    try {
      const payload = await importEncryptedBackup(importFileText, importPw);
      await onImportEntries(payload.entries);
      setImportPw('');
      setImportFileText('');
      setStatus(`Berhasil mengimpor ${payload.entries.length} entri dari cadangan terenkripsi.`);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Gagal mendekripsi cadangan. Pastikan password cadangan benar.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleLogoutAll() {
    setBusy(true);
    setError(null);
    try {
      await logoutAllDevices();
      onLoggedOutAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal logout dari semua perangkat.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="security-modal-title"
    >
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <h2 id="security-modal-title" className="text-lg font-semibold text-white">
            Keamanan & Cadangan Vault
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup pengaturan keamanan"
            className="rounded-lg px-2 py-1 text-sm text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            ✕
          </button>
        </div>

        <div className="mt-4 flex flex-wrap gap-2 border-b border-slate-800 pb-3 text-xs">
          <button
            type="button"
            onClick={() => setTab('password')}
            className={`rounded-lg px-3 py-1.5 font-medium ${
              tab === 'password'
                ? 'bg-emerald-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            Ganti Master Password
          </button>
          <button
            type="button"
            onClick={() => setTab('backup')}
            className={`rounded-lg px-3 py-1.5 font-medium ${
              tab === 'backup'
                ? 'bg-emerald-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            Ekspor / Impor Terenkripsi
          </button>
          <button
            type="button"
            onClick={() => setTab('sessions')}
            className={`rounded-lg px-3 py-1.5 font-medium ${
              tab === 'sessions'
                ? 'bg-emerald-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            Sesi & Perangkat
          </button>
        </div>

        {status && (
          <p
            aria-live="polite"
            className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200"
          >
            {status}
          </p>
        )}
        {error && (
          <p
            role="alert"
            className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200"
          >
            {error}
          </p>
        )}

        {tab === 'password' && (
          <form onSubmit={handleChangeMasterPassword} className="mt-4 space-y-4">
            <p className="text-xs text-slate-400">
              Mengganti master password akan membuat salt baru, menurunkan kunci enkripsi baru,
              mengenkripsi ulang seluruh vault di browser, dan mencabut sesi perangkat lain.
            </p>
            <div>
              <label htmlFor="cur-pw" className="block text-xs font-medium text-slate-200">
                Master Password Saat Ini
              </label>
              <input
                id="cur-pw"
                type="password"
                required
                value={currentPw}
                onChange={(e) => setCurrentPw(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="new-pw" className="block text-xs font-medium text-slate-200">
                Master Password Baru
              </label>
              <input
                id="new-pw"
                type="password"
                required
                minLength={12}
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <PasswordStrengthMeter password={newPw} />
            </div>
            <div>
              <label htmlFor="conf-new-pw" className="block text-xs font-medium text-slate-200">
                Konfirmasi Master Password Baru
              </label>
              <input
                id="conf-new-pw"
                type="password"
                required
                minLength={12}
                value={confirmNewPw}
                onChange={(e) => setConfirmNewPw(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
            >
              {busy ? 'Memproses...' : 'Enkripsi Ulang & Simpan Master Password'}
            </button>
          </form>
        )}

        {tab === 'backup' && (
          <div className="mt-4 space-y-6">
            <form
              onSubmit={handleExportBackup}
              className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4"
            >
              <h3 className="text-sm font-semibold text-white">Ekspor Cadangan Terenkripsi</h3>
              <p className="text-xs text-slate-400">
                File <code>.aegis.json</code> dienkripsi menggunakan Argon2id + AES-256-GCM dengan
                password cadangan pilihan Anda.
              </p>
              <input
                type="password"
                required
                minLength={8}
                value={backupPw}
                onChange={(e) => setBackupPw(e.target.value)}
                placeholder="Password enkripsi cadangan (min. 8 karakter)"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
              >
                Unduh Cadangan Terenkripsi ({entries.length} entri)
              </button>
            </form>

            <form
              onSubmit={handleImportBackup}
              className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4"
            >
              <h3 className="text-sm font-semibold text-white">Impor Cadangan Terenkripsi</h3>
              <input
                type="file"
                accept=".json,.aegis.json"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (file) {
                    setImportFileText(await file.text());
                  }
                }}
                className="block w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-slate-800 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-200 hover:file:bg-slate-700"
              />
              <input
                type="password"
                required
                value={importPw}
                onChange={(e) => setImportPw(e.target.value)}
                placeholder="Password untuk membuka file cadangan"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-60"
              >
                Dekripsi & Gabungkan ke Vault
              </button>
            </form>
          </div>
        )}

        {tab === 'sessions' && (
          <div className="mt-4 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Sesi Aktif</h3>
              <button
                type="button"
                onClick={handleLogoutAll}
                disabled={busy}
                className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
              >
                Logout dari Semua Perangkat
              </button>
            </div>
            {loadingSessions ? (
              <p className="text-xs text-slate-400">Memuat daftar sesi...</p>
            ) : sessions.length === 0 ? (
              <p className="text-xs text-slate-400">Tidak ada sesi aktif.</p>
            ) : (
              <ul className="space-y-2">
                {sessions.map((s) => (
                  <li
                    key={s.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-200">
                        {s.userAgent ?? 'Perangkat tidak diketahui'}
                      </span>
                      {s.isCurrent && (
                        <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                          Perangkat Ini
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-slate-400">
                      IP: {s.ipAddress ?? '-'} • Terakhir aktif:{' '}
                      {new Date(s.lastSeenAt).toLocaleString('id-ID')}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
