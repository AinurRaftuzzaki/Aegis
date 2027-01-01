'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  generatePassphrase,
  generateRandomPassword,
  PASSPHRASE_WORDLIST_SIZE,
} from '@/lib/password-generator';
import { PasswordStrengthMeter } from '@/components/security/PasswordStrengthMeter';

interface PasswordGeneratorPanelProps {
  onCopy: (value: string, label: string) => Promise<void>;
  onUsePassword?: (generated: string) => void;
}

export function PasswordGeneratorPanel({ onCopy, onUsePassword }: PasswordGeneratorPanelProps) {
  const [mode, setMode] = useState<'random' | 'passphrase'>('random');
  const [length, setLength] = useState(20);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(false);

  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState('-');
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  const [generated, setGenerated] = useState('');
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(() => {
    setError(null);
    try {
      if (mode === 'random') {
        setGenerated(
          generateRandomPassword({
            length,
            lowercase,
            uppercase,
            digits,
            symbols,
            excludeAmbiguous,
          }),
        );
      } else {
        setGenerated(
          generatePassphrase({
            wordCount,
            separator,
            capitalize,
            includeNumber,
          }),
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal membuat password.');
    }
  }, [
    mode,
    length,
    lowercase,
    uppercase,
    digits,
    symbols,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ]);

  useEffect(() => {
    regenerate();
  }, [regenerate]);

  return (
    <section
      aria-label="Generator Password CSPRNG"
      className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Generator Password</h2>
          <p className="text-xs text-slate-400">
            Menggunakan <code className="text-emerald-300">crypto.getRandomValues</code> dengan{' '}
            <em>rejection sampling</em> (tanpa modulo bias).
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-1 text-xs">
          <button
            type="button"
            onClick={() => setMode('random')}
            className={`rounded-md px-3 py-1 font-medium transition ${
              mode === 'random' ? 'bg-emerald-600 text-white' : 'text-slate-300 hover:text-white'
            }`}
          >
            Acak Karakter
          </button>
          <button
            type="button"
            onClick={() => setMode('passphrase')}
            className={`rounded-md px-3 py-1 font-medium transition ${
              mode === 'passphrase'
                ? 'bg-emerald-600 text-white'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Passphrase
          </button>
        </div>
      </div>

      <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <code className="break-all font-mono text-sm text-emerald-300">{generated}</code>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={regenerate}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Acak Ulang
            </button>
            <button
              type="button"
              onClick={() => void onCopy(generated, 'Password hasil generator')}
              disabled={!generated}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              Salin
            </button>
            {onUsePassword && (
              <button
                type="button"
                onClick={() => onUsePassword(generated)}
                disabled={!generated}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                Pakai di Entri Baru
              </button>
            )}
          </div>
        </div>
        <PasswordStrengthMeter password={generated} />
      </div>

      {error && (
        <p role="alert" className="mt-3 text-xs text-rose-300">
          {error}
        </p>
      )}

      {mode === 'random' ? (
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="gen-length"
              className="flex justify-between text-xs font-medium text-slate-300"
            >
              <span>Panjang</span>
              <span>{length} karakter</span>
            </label>
            <input
              id="gen-length"
              type="range"
              min={8}
              max={64}
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
              className="mt-2 w-full accent-emerald-500"
            />
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs text-slate-300">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={lowercase}
                onChange={(e) => setLowercase(e.target.checked)}
                className="accent-emerald-500"
              />
              Huruf kecil (a-z)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={uppercase}
                onChange={(e) => setUppercase(e.target.checked)}
                className="accent-emerald-500"
              />
              Huruf besar (A-Z)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={digits}
                onChange={(e) => setDigits(e.target.checked)}
                className="accent-emerald-500"
              />
              Angka (0-9)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={symbols}
                onChange={(e) => setSymbols(e.target.checked)}
                className="accent-emerald-500"
              />
              Simbol (!@#...)
            </label>
            <label className="col-span-2 flex items-center gap-2 text-slate-400">
              <input
                type="checkbox"
                checked={excludeAmbiguous}
                onChange={(e) => setExcludeAmbiguous(e.target.checked)}
                className="accent-emerald-500"
              />
              Hindari karakter ambigu (0, O, 1, l, I)
            </label>
          </div>
        </div>
      ) : (
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="gen-words"
              className="flex justify-between text-xs font-medium text-slate-300"
            >
              <span>Jumlah Kata (wordlist {PASSPHRASE_WORDLIST_SIZE} kata)</span>
              <span>{wordCount} kata</span>
            </label>
            <input
              id="gen-words"
              type="range"
              min={3}
              max={10}
              value={wordCount}
              onChange={(e) => setWordCount(Number(e.target.value))}
              className="mt-2 w-full accent-emerald-500"
            />
          </div>
          <div className="space-y-2 text-xs text-slate-300">
            <div className="flex items-center gap-2">
              <label htmlFor="gen-sep" className="text-slate-400">
                Pemisah:
              </label>
              <select
                id="gen-sep"
                value={separator}
                onChange={(e) => setSeparator(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
              >
                <option value="-">Tanda hubung (-)</option>
                <option value="_">Garis bawah (_)</option>
                <option value=".">Titik (.)</option>
                <option value=" ">Spasi ( )</option>
              </select>
            </div>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={capitalize}
                onChange={(e) => setCapitalize(e.target.checked)}
                className="accent-emerald-500"
              />
              Kapitalisasi awal kata
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={includeNumber}
                onChange={(e) => setIncludeNumber(e.target.checked)}
                className="accent-emerald-500"
              />
              Sertakan 2 digit angka acak
            </label>
          </div>
        </div>
      )}
    </section>
  );
}
