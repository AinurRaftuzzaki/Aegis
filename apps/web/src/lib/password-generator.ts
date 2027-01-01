const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}|;:,.<>?';
const AMBIGUOUS_CHARS = new Set(['0', 'O', 'o', '1', 'l', 'I']);

// Curated educational Diceware-style wordlist (128 distinct common words = 7 bits/word)
const WORDLIST: readonly string[] = [
  'alpha',
  'amber',
  'anchor',
  'apple',
  'apricot',
  'arcade',
  'arctic',
  'arrow',
  'atlas',
  'aurora',
  'autumn',
  'badge',
  'bamboo',
  'banner',
  'beacon',
  'berry',
  'binary',
  'birch',
  'bison',
  'blazer',
  'blossom',
  'boulder',
  'breeze',
  'bridge',
  'bronze',
  'canyon',
  'canvas',
  'carbon',
  'cascade',
  'castle',
  'cedar',
  'cipher',
  'citadel',
  'clover',
  'cobalt',
  'comet',
  'compass',
  'copper',
  'coral',
  'cosmic',
  'crater',
  'crimson',
  'crystal',
  'cypress',
  'dagger',
  'delta',
  'desert',
  'diamond',
  'dolphin',
  'dragon',
  'drift',
  'eagle',
  'eclipse',
  'emerald',
  'ember',
  'enigma',
  'falcon',
  'feather',
  'fjord',
  'flame',
  'flint',
  'forest',
  'fossil',
  'fox',
  'galaxy',
  'garnet',
  'gazelle',
  'geyser',
  'glacier',
  'granite',
  'griffin',
  'harbor',
  'harvest',
  'haven',
  'hawk',
  'hazel',
  'helium',
  'horizon',
  'hunter',
  'indigo',
  'iris',
  'island',
  'ivory',
  'jade',
  'jaguar',
  'jasper',
  'juniper',
  'kestrel',
  'keystone',
  'kingdom',
  'lagoon',
  'lantern',
  'lapis',
  'laurel',
  'legend',
  'lemon',
  'leopard',
  'lichen',
  'lightning',
  'lotus',
  'lunar',
  'lynx',
  'magnet',
  'maple',
  'marble',
  'meadow',
  'mercury',
  'meteor',
  'mirage',
  'monarch',
  'monsoon',
  'mosaic',
  'nebula',
  'nectar',
  'nickel',
  'nimbus',
  'nomad',
  'nordic',
  'nova',
  'obsidian',
  'ocean',
  'olive',
  'onyx',
  'opal',
  'orbit',
  'orchid',
  'orion',
  'osprey',
];

export interface PasswordGeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseGeneratorOptions {
  wordCount: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

/**
 * Unbiased cryptographically secure random integer in [0, max).
 * Uses rejection sampling over 32-bit unsigned integers from crypto.getRandomValues.
 */
export function secureRandomInt(max: number): number {
  if (!Number.isInteger(max) || max <= 0) {
    throw new Error('max must be a positive integer');
  }
  if (max === 1) {
    return 0;
  }

  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  while (true) {
    globalThis.crypto.getRandomValues(buf);
    const val = buf[0] ?? 0;
    if (val < limit) {
      return val % max;
    }
  }
}

function filterAmbiguous(chars: string, exclude: boolean): string {
  if (!exclude) return chars;
  return Array.from(chars)
    .filter((ch) => !AMBIGUOUS_CHARS.has(ch))
    .join('');
}

function shuffleArray<T>(items: T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = arr[i];
    arr[i] = arr[j] as T;
    arr[j] = tmp as T;
  }
  return arr;
}

export function generateRandomPassword(options: PasswordGeneratorOptions): string {
  const length = Math.max(8, Math.min(64, Math.floor(options.length)));

  const pools: string[] = [];
  if (options.lowercase) pools.push(filterAmbiguous(LOWERCASE, options.excludeAmbiguous));
  if (options.uppercase) pools.push(filterAmbiguous(UPPERCASE, options.excludeAmbiguous));
  if (options.digits) pools.push(filterAmbiguous(DIGITS, options.excludeAmbiguous));
  if (options.symbols) pools.push(filterAmbiguous(SYMBOLS, options.excludeAmbiguous));

  const activePools = pools.filter((p) => p.length > 0);
  if (activePools.length === 0) {
    throw new Error('Pilih minimal satu jenis karakter.');
  }

  const combined = activePools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each enabled pool
  for (const pool of activePools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomInt(pool.length)] as string);
    }
  }

  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)] as string);
  }

  return shuffleArray(chars).join('');
}

export function generatePassphrase(options: PassphraseGeneratorOptions): string {
  const count = Math.max(3, Math.min(10, Math.floor(options.wordCount)));
  const words: string[] = [];

  for (let i = 0; i < count; i++) {
    const raw = WORDLIST[secureRandomInt(WORDLIST.length)] as string;
    words.push(options.capitalize ? raw.charAt(0).toUpperCase() + raw.slice(1) : raw);
  }

  if (options.includeNumber && words.length > 0) {
    const idx = secureRandomInt(words.length);
    const num = secureRandomInt(100).toString().padStart(2, '0');
    words[idx] = `${words[idx]}${num}`;
  }

  return words.join(options.separator);
}

export const PASSPHRASE_WORDLIST_SIZE = WORDLIST.length;
