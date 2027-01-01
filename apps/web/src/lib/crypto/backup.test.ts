import { describe, expect, it } from 'vitest';
import type { VaultEntry } from '@aegis/shared';
import { exportEncryptedBackup, importEncryptedBackup } from './backup';

const TEST_PARAMS = {
  memorySize: 1024,
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
};

describe('Encrypted backup export/import', () => {
  it('exports and imports encrypted backup round-trip and rejects wrong password or tampering', async () => {
    const entries: VaultEntry[] = [
      {
        id: 'backup-1',
        title: 'Example Service',
        username: 'alice@example.com',
        password: 'Backup!Secret#2027',
        url: 'https://example.com',
        notes: 'Penting',
        tags: ['cadangan'],
        createdAt: '2027-01-01T00:00:00.000Z',
        updatedAt: '2027-01-01T00:00:00.000Z',
      },
    ];

    const backup = await exportEncryptedBackup(entries, 'backup-passphrase-123', TEST_PARAMS);
    expect(backup.format).toBe('aegis-backup-v1');
    const json = JSON.stringify(backup);

    const restored = await importEncryptedBackup(json, 'backup-passphrase-123');
    expect(restored.entries).toEqual(entries);

    // Wrong password rejected
    await expect(importEncryptedBackup(json, 'wrong-passphrase')).rejects.toThrow();

    // Tampered envelope rejected
    const tampered = {
      ...backup,
      envelope: {
        ...backup.envelope,
        ciphertext: backup.envelope.ciphertext.slice(0, -2) + 'AA',
      },
    };
    await expect(
      importEncryptedBackup(JSON.stringify(tampered), 'backup-passphrase-123'),
    ).rejects.toThrow();
  });
});
