export type StrengthScore = 0 | 1 | 2 | 3 | 4;

export interface PasswordStrengthResult {
  score: StrengthScore;
  label: string;
  entropyBits: number;
  feedback: string[];
}

function hasSequentialRun(password: string): boolean {
  const lower = password.toLowerCase();
  let ascending = 1;
  let descending = 1;

  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    if (curr === prev + 1) {
      ascending++;
      descending = 1;
    } else if (curr === prev - 1) {
      descending++;
      ascending = 1;
    } else {
      ascending = 1;
      descending = 1;
    }
    if (ascending >= 4 || descending >= 4) {
      return true;
    }
  }
  return false;
}

function hasRepeatedRun(password: string): boolean {
  return /(.)\1{2,}/.test(password);
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (password.length === 0) {
    return {
      score: 0,
      label: 'Kosong',
      entropyBits: 0,
      feedback: ['Masukkan password untuk melihat estimasi kekuatan.'],
    };
  }

  let poolSize = 0;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 32;
  if (poolSize === 0) poolSize = 26;

  let entropyBits = Math.round(password.length * Math.log2(poolSize));
  const feedback: string[] = [];

  if (password.length < 12) {
    feedback.push('Gunakan minimal 12 karakter (lebih baik 16+ karakter).');
  }
  if (!hasUpper || !hasLower) {
    feedback.push('Kombinasikan huruf besar dan huruf kecil.');
  }
  if (!hasDigit) {
    feedback.push('Tambahkan angka untuk memperluas ruang kemungkinan.');
  }
  if (!hasSymbol) {
    feedback.push('Tambahkan simbol atau gunakan passphrase multi-kata.');
  }

  if (hasRepeatedRun(password)) {
    entropyBits = Math.max(0, entropyBits - 18);
    feedback.push('Hindari pengulangan karakter beruntun (mis. "aaa").');
  }
  if (hasSequentialRun(password)) {
    entropyBits = Math.max(0, entropyBits - 18);
    feedback.push('Hindari urutan karakter berurutan (mis. "1234" atau "abcd").');
  }

  let score: StrengthScore;
  let label: string;

  if (password.length < 8 || entropyBits < 36) {
    score = 0;
    label = 'Sangat Lemah';
  } else if (entropyBits < 52) {
    score = 1;
    label = 'Lemah';
  } else if (entropyBits < 70) {
    score = 2;
    label = 'Sedang';
  } else if (entropyBits < 92) {
    score = 3;
    label = 'Kuat';
  } else {
    score = 4;
    label = 'Sangat Kuat';
  }

  return {
    score,
    label,
    entropyBits,
    feedback,
  };
}
