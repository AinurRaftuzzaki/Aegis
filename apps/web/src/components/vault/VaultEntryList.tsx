'use client';

import { useState } from 'react';
import type { VaultEntry } from '@aegis/shared';
import { checkPasswordBreach, type BreachCheckResult } from '@/lib/breach-check';

interface VaultEntryListProps {
  entries: VaultEntry[];
  duplicateCountByEntryId: Record<string, number>;
  onEdit: (entry: VaultEntry) => void;
  onDelete: (entryId: string) => Promise<void>;
  onCopy: (value: string, label: string) => Promise<void>;
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function breachStateKey(entry: VaultEntry): string {
  return `${entry.id}:${entry.password}`;
}

export function VaultEntryList({
  entries,
  duplicateCountByEntryId,
  onEdit,
  onDelete,
  onCopy,
}: VaultEntryListProps) {
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [breachResults, setBreachResults] = useState<Record<string, BreachCheckResult>>({});
  const [breachCheckingId, setBreachCheckingId] = useState<string | null>(null);
  const [breachErrorById, setBreachErrorById] = useState<Record<string, string>>({});

  function toggleReveal(id: string) {
    setRevealedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  async function handleCheckBreach(entry: VaultEntry) {
    const stateKey = breachStateKey(entry);
    setBreachCheckingId(entry.id);
    setBreachErrorById((prev) => {
      const next = { ...prev };
      delete next[stateKey];
      return next;
    });
    try {
      const result = await checkPasswordBreach(entry.password);
      setBreachResults((prev) => ({ ...prev, [stateKey]: result }));
    } catch (error) {
      setBreachErrorById((prev) => ({
        ...prev,
        [stateKey]: error instanceof Error ? error.message : 'Gagal memeriksa kebocoran.',
      }));
    } finally {
      setBreachCheckingId(null);
    }
  }

  if (entries.length === 0) {
    return (
      <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center">
        <p className="text-sm text-slate-400">
          Belum ada entri yang cocok. Klik <strong>+ Tambah Entri</strong> untuk menyimpan
          kredensial terenkripsi pertama Anda.
        </p>
      </div>
    );
  }

  return (
    <ul className="space-y-3" aria-label="Daftar entri vault">
      {entries.map((entry) => {
        const isRevealed = Boolean(revealedIds[entry.id]);
        const isConfirmingDelete = confirmDeleteId === entry.id;
        const dupCount = duplicateCountByEntryId[entry.id];
        const stateKey = breachStateKey(entry);
        const breach = breachResults[stateKey];
        const breachErr = breachErrorById[stateKey];
        const isChecking = breachCheckingId === entry.id;

        return (
          <li
            key={entry.id}
            className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 transition hover:border-slate-700"
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-base font-semibold text-white">{entry.title}</h3>
                  {dupCount !== undefined && dupCount >= 2 && (
                    <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
                      ⚠ Password ganda ({dupCount} entri)
                    </span>
                  )}
                  {entry.tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs text-slate-300"
                    >
                      #{tag}
                    </span>
                  ))}
                </div>

                <p className="mt-1 text-sm text-slate-300">
                  <span className="text-slate-500">Username:</span> {entry.username}
                </p>

                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <span className="text-xs text-slate-500">Password:</span>
                  <code className="rounded bg-slate-950 px-2 py-1 font-mono text-xs text-emerald-300">
                    {isRevealed ? entry.password : '••••••••••••'}
                  </code>
                  <button
                    type="button"
                    onClick={() => toggleReveal(entry.id)}
                    className="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    {isRevealed ? 'Sembunyikan' : 'Tampilkan'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onCopy(entry.password, 'Password')}
                    className="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Salin Password
                  </button>
                  <button
                    type="button"
                    onClick={() => onCopy(entry.username, 'Username')}
                    className="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Salin Username
                  </button>
                  <button
                    type="button"
                    disabled={isChecking}
                    onClick={() => void handleCheckBreach(entry)}
                    className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                  >
                    {isChecking ? 'Memeriksa...' : 'Cek Kebocoran (k-Anonymity)'}
                  </button>
                </div>

                {breach && (
                  <p
                    className={`mt-2 text-xs ${
                      breach.breached ? 'text-rose-300' : 'text-emerald-300'
                    }`}
                  >
                    {breach.breached
                      ? `⚠ Ditemukan dalam ${breach.count.toLocaleString('id-ID')} kebocoran data! Segera ganti password ini.`
                      : `Aman — tidak ditemukan pada basis data kebocoran.`}{' '}
                    <span className="text-slate-500">(Prefix dikirim: {breach.prefixSent})</span>
                  </p>
                )}

                {breachErr && <p className="mt-2 text-xs text-rose-300">{breachErr}</p>}

                {entry.url && (
                  <p className="mt-2 truncate text-xs text-slate-400">
                    <span className="text-slate-500">URL:</span>{' '}
                    {isSafeHttpUrl(entry.url) ? (
                      <a
                        href={entry.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-emerald-400 hover:underline"
                      >
                        {entry.url}
                      </a>
                    ) : (
                      <span className="text-slate-300">{entry.url}</span>
                    )}
                  </p>
                )}

                {entry.notes && (
                  <p className="mt-2 whitespace-pre-wrap rounded-lg bg-slate-950/70 p-2.5 text-xs text-slate-300">
                    {entry.notes}
                  </p>
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onEdit(entry)}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  Ubah
                </button>
                {isConfirmingDelete ? (
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={async () => {
                        await onDelete(entry.id);
                        setConfirmDeleteId(null);
                      }}
                      className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
                    >
                      Konfirmasi Hapus
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(null)}
                      className="rounded-lg border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      Batal
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(entry.id)}
                    className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
                  >
                    Hapus
                  </button>
                )}
              </div>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
