import {
  CRYPTO_FORMAT_VERSION,
  DEFAULT_ARGON2ID_PARAMS,
  type Argon2idParams,
  type EncryptedBackupV1,
  type VaultEntry,
  type VaultPayloadV1,
} from '@aegis/shared';
import { fromBase64Url, toBase64Url } from './encoding';
import { deriveKeys, generateSalt } from './kdf';
import { decryptVault, encryptVault } from './vault-crypto';

export async function exportEncryptedBackup(
  entries: VaultEntry[],
  backupPassword: string,
  kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Promise<EncryptedBackupV1> {
  if (backupPassword.length === 0) {
    throw new Error('Password cadangan tidak boleh kosong');
  }

  const salt = generateSalt();
  const { encryptionKey } = await deriveKeys(backupPassword, salt, kdfParams);
  const payload: VaultPayloadV1 = {
    version: CRYPTO_FORMAT_VERSION,
    updatedAt: new Date().toISOString(),
    entries,
  };
  const envelope = await encryptVault(payload, encryptionKey);

  return {
    format: 'aegis-backup-v1',
    kdf: 'argon2id',
    kdfParams,
    salt: toBase64Url(salt),
    envelope,
  };
}

export async function importEncryptedBackup(
  rawJson: string,
  backupPassword: string,
): Promise<VaultPayloadV1> {
  if (backupPassword.length === 0) {
    throw new Error('Password cadangan tidak boleh kosong');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('File cadangan bukan JSON yang valid');
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('Struktur cadangan tidak valid');
  }

  const backup = parsed as Partial<EncryptedBackupV1>;
  if (
    backup.format !== 'aegis-backup-v1' ||
    backup.kdf !== 'argon2id' ||
    !backup.salt ||
    !backup.kdfParams ||
    !backup.envelope
  ) {
    throw new Error('Format file cadangan tidak didukung');
  }

  const salt = fromBase64Url(backup.salt);
  const { encryptionKey } = await deriveKeys(backupPassword, salt, backup.kdfParams);
  return decryptVault(backup.envelope, encryptionKey);
}
