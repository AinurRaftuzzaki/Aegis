'use client';

import { useEffect, useState, type FormEvent } from 'react';
import type { VaultEntry } from '@aegis/shared';
import { generateRandomPassword } from '@/lib/password-generator';
import { PasswordStrengthMeter } from '@/components/security/PasswordStrengthMeter';

export interface VaultEntryFormValues {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  tags: string[];
}

interface VaultEntryModalProps {
  isOpen: boolean;
  editingEntry: VaultEntry | null;
  initialPassword?: string | undefined;
  isSaving: boolean;
  onClose: () => void;
  onSave: (values: VaultEntryFormValues) => Promise<void>;
}

export function VaultEntryModal({
  isOpen,
  editingEntry,
  initialPassword,
  isSaving,
  onClose,
  onSave,
}: VaultEntryModalProps) {
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [notes, setNotes] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    if (editingEntry) {
      setTitle(editingEntry.title);
      setUsername(editingEntry.username);
      setPassword(editingEntry.password);
      setUrl(editingEntry.url ?? '');
      setNotes(editingEntry.notes ?? '');
      setTagsText(editingEntry.tags.join(', '));
    } else {
      setTitle('');
      setUsername('');
      setPassword(initialPassword ?? '');
      setUrl('');
      setNotes('');
      setTagsText('');
    }
    setShowPassword(false);
  }, [isOpen, editingEntry, initialPassword]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isSaving) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, isSaving, onClose]);

  if (!isOpen) {
    return null;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tags = tagsText
      .split(',')
      .map((t) => t.trim())
      .filter((t) => t.length > 0);

    try {
      await onSave({
        title: title.trim(),
        username: username.trim(),
        password,
        url: url.trim(),
        notes: notes.trim(),
        tags: Array.from(new Set(tags)),
      });
    } catch {
      // Error banner is handled by parent vault page; prevent unhandled rejection
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-entry-modal-title"
    >
      <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <h2 id="vault-entry-modal-title" className="text-lg font-semibold text-white">
            {editingEntry ? 'Ubah Entri Vault' : 'Tambah Entri Baru'}
          </h2>
          <button
            type="button"
            onClick={onClose}
            disabled={isSaving}
            aria-label="Tutup modal"
            className="rounded-lg px-2 py-1 text-sm text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            ✕
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div>
            <label htmlFor="entry-title" className="block text-sm font-medium text-slate-200">
              Judul *
            </label>
            <input
              id="entry-title"
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Contoh: GitHub, Gmail, Bank"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
          </div>

          <div>
            <label htmlFor="entry-username" className="block text-sm font-medium text-slate-200">
              Username / Email *
            </label>
            <input
              id="entry-username"
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="nama@contoh.com"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="entry-password" className="block text-sm font-medium text-slate-200">
                Password *
              </label>
              <button
                type="button"
                onClick={() => {
                  setPassword(
                    generateRandomPassword({
                      length: 20,
                      lowercase: true,
                      uppercase: true,
                      digits: true,
                      symbols: true,
                      excludeAmbiguous: false,
                    }),
                  );
                  setShowPassword(true);
                }}
                className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
              >
                Generate Password Kuat
              </button>
            </div>
            <div className="relative mt-1">
              <input
                id="entry-password"
                type={showPassword ? 'text' : 'password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Masukkan atau tempel password"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-20 font-mono text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded px-2 py-1 text-xs text-slate-400 hover:text-slate-200"
              >
                {showPassword ? 'Sembunyi' : 'Lihat'}
              </button>
            </div>
            <PasswordStrengthMeter password={password} />
          </div>

          <div>
            <label htmlFor="entry-url" className="block text-sm font-medium text-slate-200">
              URL
            </label>
            <input
              id="entry-url"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
          </div>

          <div>
            <label htmlFor="entry-tags" className="block text-sm font-medium text-slate-200">
              Tag (pisahkan dengan koma)
            </label>
            <input
              id="entry-tags"
              type="text"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="kerja, dev, finansial"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
          </div>

          <div>
            <label htmlFor="entry-notes" className="block text-sm font-medium text-slate-200">
              Catatan
            </label>
            <textarea
              id="entry-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Catatan tambahan (terenkripsi bersama vault)"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={isSaving}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
            >
              Batal
            </button>
            <button
              type="submit"
              disabled={isSaving}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
            >
              {isSaving ? 'Menyimpan...' : editingEntry ? 'Simpan Perubahan' : 'Tambah Entri'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
