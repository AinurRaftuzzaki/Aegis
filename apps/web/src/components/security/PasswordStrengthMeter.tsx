'use client';

import { useMemo } from 'react';
import { evaluatePasswordStrength, type StrengthScore } from '@/lib/password-strength';

const BAR_COLORS: Record<StrengthScore, string> = {
  0: 'bg-rose-500',
  1: 'bg-orange-500',
  2: 'bg-amber-400',
  3: 'bg-lime-400',
  4: 'bg-emerald-400',
};

const TEXT_COLORS: Record<StrengthScore, string> = {
  0: 'text-rose-300',
  1: 'text-orange-300',
  2: 'text-amber-300',
  3: 'text-lime-300',
  4: 'text-emerald-300',
};

export function PasswordStrengthMeter({ password }: { password: string }) {
  const result = useMemo(() => evaluatePasswordStrength(password), [password]);
  const widthPercent = password.length === 0 ? 0 : ((result.score + 1) / 5) * 100;

  return (
    <div className="mt-2 space-y-1.5" aria-live="polite">
      <div className="flex items-center justify-between text-xs">
        <span className={`font-medium ${TEXT_COLORS[result.score]}`}>Kekuatan: {result.label}</span>
        <span className="text-slate-400">~{result.entropyBits} bit entropi (dihitung lokal)</span>
      </div>
      <div
        className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={4}
        aria-valuenow={result.score}
        aria-label="Indikator kekuatan password"
      >
        <div
          className={`h-full transition-all duration-200 ${BAR_COLORS[result.score]}`}
          style={{ width: `${widthPercent}%` }}
        />
      </div>
      {password.length > 0 && result.feedback.length > 0 && (
        <ul className="space-y-0.5 text-[11px] text-slate-400">
          {result.feedback.slice(0, 2).map((tip) => (
            <li key={tip}>• {tip}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
