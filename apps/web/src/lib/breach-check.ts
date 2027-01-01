import { toHex, utf8Encode } from './crypto/encoding';

export interface BreachCheckResult {
  breached: boolean;
  count: number;
  prefixSent: string;
}

export async function sha1HexUpper(input: string): Promise<string> {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is not available');
  }
  const digest = await globalThis.crypto.subtle.digest('SHA-1', utf8Encode(input));
  return toHex(new Uint8Array(digest)).toUpperCase();
}

export function parseHibpRangeResponse(body: string, targetSuffix: string): number {
  const normalizedTarget = targetSuffix.toUpperCase();
  const lines = body.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [suffix, countRaw] = trimmed.split(':');
    if (suffix?.toUpperCase() === normalizedTarget) {
      const count = Number.parseInt(countRaw ?? '0', 10);
      return Number.isFinite(count) && count > 0 ? count : 0;
    }
  }
  return 0;
}

/**
 * Checks whether a password appears in known data breaches using k-anonymity:
 * 1. Computes SHA-1 locally in the browser.
 * 2. Sends ONLY the first 5 hex characters to HIBP Pwned Passwords Range API.
 * 3. Matches the remaining 35-character suffix locally in browser memory.
 */
export async function checkPasswordBreach(
  password: string,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<BreachCheckResult> {
  if (!password) {
    return { breached: false, count: 0, prefixSent: '' };
  }

  const fullHash = await sha1HexUpper(password);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  const response = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
    method: 'GET',
    headers: {
      'Add-Padding': 'true',
    },
  });

  if (!response.ok) {
    throw new Error(`Layanan k-anonymity mengembalikan HTTP ${response.status}`);
  }

  const text = await response.text();
  const count = parseHibpRangeResponse(text, suffix);

  return {
    breached: count > 0,
    count,
    prefixSent: prefix,
  };
}
