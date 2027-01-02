'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { CRYPTO_FORMAT_VERSION, type VaultEntry, type VaultPayloadV1 } from '@aegis/shared';
import { ApiError, fetchVault, updateVault } from '@/lib/api-client';
import { ClipboardAutoClearManager, type ClipboardStatus } from '@/lib/clipboard';
import { decryptVault, encryptVault } from '@/lib/crypto';
import { findDuplicatePasswords } from '@/lib/security-audit';
import { useVaultSession } from '@/lib/vault-session';
import { VaultEntryList } from '@/components/vault/VaultEntryList';
import { VaultEntryModal, type VaultEntryFormValues } from '@/components/vault/VaultEntryModal';
import { PasswordGeneratorPanel } from '@/components/vault/PasswordGeneratorPanel';
import { SecuritySettingsModal } from '@/components/vault/SecuritySettingsModal';
import { ThemeToggle } from '@/components/ui/ThemeToggle';

export default function VaultPage() {
  const router = useRouter();
  const {
    user,
    encryptionKey,
    isUnlocked,
    lockReason,
    idleTimeoutSeconds,
    idleSecondsRemaining,
    setIdleTimeoutSeconds,
    setUnlockedSession,
    clearSession,
    lock,
    logout,
  } = useVaultSession();

  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [vaultVersion, setVaultVersion] = useState<number>(1);
  const [isLoading, setIsLoading] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [clipboardStatus, setClipboardStatus] = useState<ClipboardStatus | null>(null);
  const clipboardManagerRef = useRef<ClipboardAutoClearManager | null>(null);

  useEffect(() => {
    const manager = new ClipboardAutoClearManager((status) => setClipboardStatus(status));
    clipboardManagerRef.current = manager;
    return () => {
      manager.dispose();
    };
  }, []);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<VaultEntry | null>(null);
  const [prefilledPassword, setPrefilledPassword] = useState<string | undefined>(undefined);
  const [showGenerator, setShowGenerator] = useState(false);
  const [isSecurityModalOpen, setIsSecurityModalOpen] = useState(false);

  const loadAndDecryptVault = useCallback(async () => {
    if (!encryptionKey) return;
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const remote = await fetchVault();
      const decrypted = await decryptVault(remote.envelope, encryptionKey);
      setEntries(decrypted.entries);
      setVaultVersion(remote.version);
    } catch (error) {
      if (error instanceof ApiError) {
        setErrorMessage(error.message);
      } else {
        setErrorMessage('Gagal mendekripsi vault. Pastikan kunci sesi valid.');
      }
    } finally {
      setIsLoading(false);
    }
  }, [encryptionKey]);

  useEffect(() => {
    if (isUnlocked && encryptionKey) {
      void loadAndDecryptVault();
    } else {
      // Clear plaintext entries immediately when locked
      setEntries([]);
    }
  }, [isUnlocked, encryptionKey, loadAndDecryptVault]);

  async function persistEntries(nextEntries: VaultEntry[]) {
    if (!encryptionKey) return;
    setIsSaving(true);
    setErrorMessage(null);
    try {
      const payload: VaultPayloadV1 = {
        version: CRYPTO_FORMAT_VERSION,
        updatedAt: new Date().toISOString(),
        entries: nextEntries,
      };
      const envelope = await encryptVault(payload, encryptionKey);
      const updated = await updateVault({
        expectedVersion: vaultVersion,
        envelope,
      });
      setEntries(nextEntries);
      setVaultVersion(updated.version);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        setErrorMessage(
          'Konflik versi terdeteksi: vault telah diubah dari perangkat/tab lain. Muat ulang vault sebelum menyimpan.',
        );
      } else if (error instanceof ApiError) {
        setErrorMessage(error.message);
      } else {
        setErrorMessage('Gagal mengenkripsi atau menyinkronkan vault.');
      }
      throw error;
    } finally {
      setIsSaving(false);
    }
  }

  async function handleSaveEntry(values: VaultEntryFormValues) {
    const now = new Date().toISOString();
    let nextEntries: VaultEntry[];

    if (editingEntry) {
      nextEntries = entries.map((item) =>
        item.id === editingEntry.id
          ? {
              ...item,
              title: values.title,
              username: values.username,
              password: values.password,
              url: values.url || undefined,
              notes: values.notes || undefined,
              tags: values.tags,
              updatedAt: now,
            }
          : item,
      );
    } else {
      const newEntry: VaultEntry = {
        id: globalThis.crypto.randomUUID(),
        title: values.title,
        username: values.username,
        password: values.password,
        url: values.url || undefined,
        notes: values.notes || undefined,
        tags: values.tags,
        createdAt: now,
        updatedAt: now,
      };
      nextEntries = [newEntry, ...entries];
    }

    await persistEntries(nextEntries);
    setIsModalOpen(false);
    setEditingEntry(null);
    setPrefilledPassword(undefined);
    setToastMessage(editingEntry ? 'Entri diperbarui & dienkripsi.' : 'Entri ditambahkan.');
  }

  async function handleDeleteEntry(entryId: string) {
    const nextEntries = entries.filter((item) => item.id !== entryId);
    try {
      await persistEntries(nextEntries);
      setToastMessage('Entri dihapus dari vault.');
    } catch {
      // Error banner is already set by persistEntries
    }
  }

  async function handleCopy(value: string, label: string) {
    try {
      if (clipboardManagerRef.current) {
        await clipboardManagerRef.current.copy(value, label, 20);
      } else {
        await navigator.clipboard.writeText(value);
      }
    } catch {
      setErrorMessage('Gagal menyalin ke clipboard.');
    }
  }

  function handleLock() {
    setEntries([]);
    void clipboardManagerRef.current?.clearNow();
    lock('manual');
  }

  async function handleLogout() {
    setEntries([]);
    await clipboardManagerRef.current?.clearNow();
    await logout();
    router.push('/login');
  }

  const duplicateAudit = useMemo(() => findDuplicatePasswords(entries), [entries]);

  const allTags = useMemo(() => {
    const tagSet = new Set<string>();
    for (const entry of entries) {
      for (const tag of entry.tags) {
        tagSet.add(tag);
      }
    }
    return Array.from(tagSet).sort();
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((entry) => {
      if (selectedTag && !entry.tags.includes(selectedTag)) {
        return false;
      }
      if (!q) return true;
      return (
        entry.title.toLowerCase().includes(q) ||
        entry.username.toLowerCase().includes(q) ||
        (entry.url?.toLowerCase().includes(q) ?? false) ||
        (entry.notes?.toLowerCase().includes(q) ?? false) ||
        entry.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [entries, searchQuery, selectedTag]);

  if (!isUnlocked || !user) {
    return (
      <main className="mx-auto flex min-h-screen max-w-lg flex-col justify-center px-6 py-12">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center shadow-xl">
          <h1 className="text-xl font-bold text-white">Vault Terkunci</h1>
          <p className="mt-2 text-sm text-slate-400">
            {lockReason === 'idle'
              ? 'Vault dikunci otomatis karena tidak ada aktivitas. Kunci enkripsi telah dibuang dari memori.'
              : 'Kunci enkripsi hanya disimpan di memori saat vault terbuka. Silakan masuk kembali untuk menurunkan kunci dari master password Anda.'}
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
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
              Vault Terbuka (Memori)
            </span>
            <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-xs text-slate-300">
              Versi Sync v{vaultVersion}
            </span>
            <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-xs text-slate-300">
              Auto-lock: {Math.floor(idleSecondsRemaining / 60)}:
              {String(idleSecondsRemaining % 60).padStart(2, '0')}
            </span>
            <label htmlFor="idle-timeout-select" className="sr-only">
              Durasi kunci otomatis
            </label>
            <select
              id="idle-timeout-select"
              value={idleTimeoutSeconds}
              onChange={(e) => setIdleTimeoutSeconds(Number(e.target.value))}
              className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-xs text-slate-300"
            >
              <option value={60}>Idle 1m</option>
              <option value={300}>Idle 5m</option>
              <option value={900}>Idle 15m</option>
            </select>
          </div>
          <h1 className="mt-2 text-xl font-bold text-white">{user.email}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ThemeToggle />
          <button
            type="button"
            onClick={() => setShowGenerator((prev) => !prev)}
            className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
          >
            {showGenerator ? 'Tutup Generator' : 'Generator Password'}
          </button>
          <button
            type="button"
            onClick={() => setIsSecurityModalOpen(true)}
            className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
          >
            Keamanan & Cadangan
          </button>
          <button
            type="button"
            onClick={() => {
              setEditingEntry(null);
              setPrefilledPassword(undefined);
              setIsModalOpen(true);
            }}
            className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
          >
            + Tambah Entri
          </button>
          <button
            type="button"
            onClick={handleLock}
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

      {errorMessage && (
        <div
          role="alert"
          className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          <span>{errorMessage}</span>
          <button
            type="button"
            onClick={() => void loadAndDecryptVault()}
            className="rounded-lg border border-rose-400/40 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
          >
            Muat Ulang Vault
          </button>
        </div>
      )}

      {clipboardStatus && (
        <div
          aria-live="polite"
          className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200"
        >
          <span>
            {clipboardStatus.label} disalin ke clipboard — akan dikosongkan otomatis dalam{' '}
            <strong>{clipboardStatus.secondsRemaining} detik</strong>.
          </span>
          <button
            type="button"
            onClick={() => void clipboardManagerRef.current?.clearNow()}
            className="rounded border border-cyan-400/40 px-2.5 py-1 font-medium text-cyan-100 hover:bg-cyan-500/20"
          >
            Kosongkan Sekarang
          </button>
        </div>
      )}

      {toastMessage && (
        <div
          aria-live="polite"
          className="mt-4 flex items-center justify-between rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200"
        >
          <span>{toastMessage}</span>
          <button
            type="button"
            onClick={() => setToastMessage(null)}
            className="text-emerald-300 hover:text-white"
          >
            ✕
          </button>
        </div>
      )}

      {duplicateAudit.affectedEntryCount > 0 && (
        <div
          role="status"
          className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
        >
          <strong>Peringatan Password Ganda (dihitung lokal):</strong> Ditemukan{' '}
          {duplicateAudit.affectedEntryCount} entri yang memakai ulang{' '}
          {duplicateAudit.duplicateGroupCount} password yang sama. Gunakan password unik per
          layanan.
        </div>
      )}

      <div className="mt-4 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-2.5 text-xs text-slate-400">
        <strong className="text-slate-300">Privasi Cek Kebocoran (k-Anonymity):</strong> Saat Anda
        menekan <em>Cek Kebocoran</em>, browser menghitung hash SHA-1 secara lokal dan{' '}
        <strong>hanya mengirim 5 karakter hex pertama</strong> ke API HIBP Pwned Passwords.
        Pencocokan sisa hash dilakukan sepenuhnya di browser Anda.
      </div>

      {showGenerator && (
        <div className="mt-6">
          <PasswordGeneratorPanel
            onCopy={handleCopy}
            onUsePassword={(generated) => {
              setEditingEntry(null);
              setPrefilledPassword(generated);
              setIsModalOpen(true);
            }}
          />
        </div>
      )}

      <section className="mt-6 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <label htmlFor="vault-search" className="sr-only">
            Cari entri vault
          </label>
          <input
            id="vault-search"
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Cari judul, username, URL, catatan, atau tag..."
            className="min-w-[240px] flex-1 rounded-xl border border-slate-800 bg-slate-900 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
          />
          <span className="text-xs text-slate-400">
            {filteredEntries.length} dari {entries.length} entri
          </span>
        </div>

        {allTags.length > 0 && (
          <div className="flex flex-wrap gap-2" aria-label="Filter berdasarkan tag">
            <button
              type="button"
              onClick={() => setSelectedTag(null)}
              className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                selectedTag === null
                  ? 'bg-emerald-600 text-white'
                  : 'border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              Semua
            </button>
            {allTags.map((tag) => (
              <button
                key={tag}
                type="button"
                onClick={() => setSelectedTag((prev) => (prev === tag ? null : tag))}
                className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                  selectedTag === tag
                    ? 'bg-emerald-600 text-white'
                    : 'border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
                }`}
              >
                #{tag}
              </button>
            ))}
          </div>
        )}

        {isLoading ? (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
            Mengambil & mendekripsi vault di browser...
          </div>
        ) : (
          <VaultEntryList
            entries={filteredEntries}
            duplicateCountByEntryId={duplicateAudit.duplicateCountByEntryId}
            onEdit={(entry) => {
              setEditingEntry(entry);
              setIsModalOpen(true);
            }}
            onDelete={handleDeleteEntry}
            onCopy={handleCopy}
          />
        )}
      </section>

      <footer className="mt-10 rounded-xl border border-amber-500/20 bg-amber-500/5 p-3 text-center text-xs text-amber-200/80">
        Proyek edukatif & portofolio — belum diaudit keamanannya. Jangan simpan kredensial penting.
      </footer>

      <VaultEntryModal
        isOpen={isModalOpen}
        editingEntry={editingEntry}
        initialPassword={prefilledPassword}
        isSaving={isSaving}
        onClose={() => {
          setIsModalOpen(false);
          setEditingEntry(null);
          setPrefilledPassword(undefined);
        }}
        onSave={handleSaveEntry}
      />

      <SecuritySettingsModal
        isOpen={isSecurityModalOpen}
        userEmail={user.email}
        entries={entries}
        vaultVersion={vaultVersion}
        onClose={() => setIsSecurityModalOpen(false)}
        onMasterPasswordChanged={(newKey, newVersion) => {
          setUnlockedSession(user, newKey);
          setVaultVersion(newVersion);
        }}
        onImportEntries={async (imported) => {
          const existingIds = new Set(entries.map((e) => e.id));
          const normalized = imported.map((item) => {
            const nextId = existingIds.has(item.id) ? globalThis.crypto.randomUUID() : item.id;
            existingIds.add(nextId);
            return nextId === item.id ? item : { ...item, id: nextId };
          });
          await persistEntries([...normalized, ...entries]);
        }}
        onLoggedOutAll={() => {
          setEntries([]);
          void clipboardManagerRef.current?.clearNow();
          clearSession();
          router.push('/login');
        }}
      />
    </main>
  );
}
