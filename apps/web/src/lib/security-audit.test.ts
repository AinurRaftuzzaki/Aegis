import { describe, expect, it, vi } from 'vitest';
import type { VaultEntry } from '@aegis/shared';
import { checkPasswordBreach, sha1HexUpper } from './breach-check';
import { findDuplicatePasswords } from './security-audit';

function makeEntry(id: string, password: string): VaultEntry {
  return {
    id,
    title: `Entry ${id}`,
    username: 'user@example.com',
    password,
    tags: [],
    createdAt: '2027-01-01T00:00:00.000Z',
    updatedAt: '2027-01-01T00:00:00.000Z',
  };
}

describe('Duplicate password detection', () => {
  it('identifies entries sharing identical passwords and ignores unique ones', () => {
    const entries = [
      makeEntry('1', 'shared-pw'),
      makeEntry('2', 'unique-pw-1'),
      makeEntry('3', 'shared-pw'),
      makeEntry('4', 'unique-pw-2'),
      makeEntry('5', 'shared-pw'),
    ];

    const result = findDuplicatePasswords(entries);
    expect(result.duplicateGroupCount).toBe(1);
    expect(result.affectedEntryCount).toBe(3);
    expect(result.duplicateCountByEntryId).toEqual({
      '1': 3,
      '3': 3,
      '5': 3,
    });
  });
});

describe('k-Anonymity password breach check', () => {
  it('computes standard SHA-1 hash locally', async () => {
    const hash = await sha1HexUpper('password');
    expect(hash).toBe('5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
  });

  it('sends ONLY the 5-char SHA-1 prefix and matches suffix locally', async () => {
    // SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      text: async () =>
        '00000000000000000000000000000000000:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n',
    });

    const breached = await checkPasswordBreach('password', mockFetch as unknown as typeof fetch);
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const requestedUrl = String(mockFetch.mock.calls[0]?.[0]);
    expect(requestedUrl).toBe('https://api.pwnedpasswords.com/range/5BAA6');
    expect(requestedUrl.split('/range/')[1]).toBe('5BAA6');
    expect(requestedUrl).not.toContain('1E4C9');

    expect(breached).toEqual({
      breached: true,
      count: 3861493,
      prefixSent: '5BAA6',
    });

    // Clean password check
    const cleanFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:2\r\n',
    });
    const clean = await checkPasswordBreach('password', cleanFetch as unknown as typeof fetch);
    expect(clean).toEqual({
      breached: false,
      count: 0,
      prefixSent: '5BAA6',
    });
  });
});
