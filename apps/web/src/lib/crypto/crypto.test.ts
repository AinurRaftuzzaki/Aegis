import { describe, expect, it } from 'vitest';
import {
  AES_GCM_IV_LENGTH_BYTES,
  CRYPTO_FORMAT_VERSION,
  type EncryptedVaultEnvelopeV1,
  type VaultPayloadV1,
} from '@aegis/shared';
import {
  decryptVault,
  deriveHkdfRaw,
  deriveKeys,
  deriveMasterIkm,
  encryptVault,
  fromBase64Url,
  fromHex,
  generateSalt,
  toBase64Url,
  toHex,
  utf8Encode,
} from './index';

const TEST_ARGON2ID_PARAMS = {
  memorySize: 1024, // 1 MiB for fast unit tests; production uses DEFAULT_ARGON2ID_PARAMS (64 MiB)
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
};

function flipFirstByte(base64Url: string): string {
  const bytes = fromBase64Url(base64Url);
  const first = bytes[0];
  if (first === undefined) {
    throw new Error('Cannot flip byte of empty buffer');
  }
  bytes[0] = first ^ 0x01;
  return toBase64Url(bytes);
}

describe('Aegis client cryptography', () => {
  describe('Known test vectors', () => {
    it('matches RFC 5869 HKDF-SHA-256 Test Case 1', async () => {
      const ikm = fromHex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b');
      const salt = fromHex('000102030405060708090a0b0c');
      const info = 'f0f1f2f3f4f5f6f7f8f9';

      // RFC 5869 Test Case 1 uses raw info bytes 0xf0..0xf9; our helper UTF-8 encodes info,
      // so we verify directly via Web Crypto HKDF for RFC 5869 bytes AND test deriveHkdfRaw determinism.
      const baseKey = await globalThis.crypto.subtle.importKey('raw', ikm, 'HKDF', false, [
        'deriveBits',
      ]);
      const bits = await globalThis.crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt,
          info: fromHex(info),
        },
        baseKey,
        42 * 8,
      );
      expect(toHex(new Uint8Array(bits))).toBe(
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
      );

      // Verify deriveHkdfRaw produces deterministic 32-byte output for domain-separated info strings
      const derivedA = await deriveHkdfRaw(ikm, salt, 'aegis:vault-enc:v1', 32);
      const derivedB = await deriveHkdfRaw(ikm, salt, 'aegis:auth:v1', 32);
      expect(derivedA).toHaveLength(32);
      expect(derivedB).toHaveLength(32);
      expect(toHex(derivedA)).not.toBe(toHex(derivedB));
    });

    it('matches standard Argon2id vector (password="password", salt="somesalt", m=65536, t=2, p=1)', async () => {
      const ikm = await deriveMasterIkm('password', utf8Encode('somesalt'), {
        memorySize: 65536,
        iterations: 2,
        parallelism: 1,
        hashLength: 32,
      });

      // Standard Argon2id v=19 reference vector for ("password", "somesalt", m=65536, t=2, p=1, len=32)
      // PHC encoded: $argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc
      expect(toHex(ikm)).toBe('09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7');
    });
  });

  describe('Key derivation and separation', () => {
    it('derives non-extractable AES-GCM encryptionKey and independent authKey', async () => {
      const salt = generateSalt();
      expect(salt).toHaveLength(16);

      const keys = await deriveKeys('correct-horse-battery-staple', salt, TEST_ARGON2ID_PARAMS);
      expect(keys.encryptionKey.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
      expect(keys.encryptionKey.extractable).toBe(false);
      expect(keys.encryptionKey.usages).toEqual(['encrypt', 'decrypt']);
      expect(fromBase64Url(keys.authKey)).toHaveLength(32);

      const sameKeys = await deriveKeys('correct-horse-battery-staple', salt, TEST_ARGON2ID_PARAMS);
      expect(sameKeys.authKey).toBe(keys.authKey);

      const otherKeys = await deriveKeys('different-master-password', salt, TEST_ARGON2ID_PARAMS);
      expect(otherKeys.authKey).not.toBe(keys.authKey);
    });
  });

  describe('AES-256-GCM vault round-trip', () => {
    it('encrypts and decrypts an empty vault and a multi-entry Unicode vault', async () => {
      const salt = generateSalt();
      const { encryptionKey } = await deriveKeys('master-pass-123!', salt, TEST_ARGON2ID_PARAMS);

      const emptyVault: VaultPayloadV1 = {
        version: CRYPTO_FORMAT_VERSION,
        updatedAt: '2027-01-01T00:00:00.000Z',
        entries: [],
      };
      const emptyEnv = await encryptVault(emptyVault, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 1,
      });
      const decryptedEmpty = await decryptVault(emptyEnv, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 1,
      });
      expect(decryptedEmpty).toEqual(emptyVault);

      const populatedVault: VaultPayloadV1 = {
        version: CRYPTO_FORMAT_VERSION,
        updatedAt: '2027-01-01T12:00:00.000Z',
        entries: [
          {
            id: 'entry-1',
            title: 'GitHub 🔐',
            username: 'ainur@example.com',
            password: 'S3cur3!P@ssw0rd#2027',
            url: 'https://github.com',
            notes: 'Catatan rahasia: kode cadangan disimpan terpisah.',
            tags: ['dev', 'utama'],
            createdAt: '2027-01-01T10:00:00.000Z',
            updatedAt: '2027-01-01T12:00:00.000Z',
          },
        ],
      };

      const env1 = await encryptVault(populatedVault, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 2,
      });
      const env2 = await encryptVault(populatedVault, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 2,
      });

      // Every encryption must use a fresh random 12-byte IV
      expect(fromBase64Url(env1.iv)).toHaveLength(AES_GCM_IV_LENGTH_BYTES);
      expect(env1.iv).not.toBe(env2.iv);
      expect(env1.ciphertext).not.toBe(env2.ciphertext);

      const decrypted = await decryptVault(env1, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 2,
      });
      expect(decrypted).toEqual(populatedVault);
    });
  });

  describe('Tamper detection and integrity rejection', () => {
    it('rejects tampered ciphertext, IV, AAD, wrong key, invalid IV length, and unsupported version', async () => {
      const salt = generateSalt();
      const { encryptionKey } = await deriveKeys(
        'valid-master-password',
        salt,
        TEST_ARGON2ID_PARAMS,
      );
      const { encryptionKey: wrongKey } = await deriveKeys(
        'wrong-master-password',
        salt,
        TEST_ARGON2ID_PARAMS,
      );

      const payload: VaultPayloadV1 = {
        version: CRYPTO_FORMAT_VERSION,
        updatedAt: '2027-01-01T00:00:00.000Z',
        entries: [
          {
            id: 'e1',
            title: 'Bank',
            username: 'alice',
            password: 'secret',
            tags: [],
            createdAt: '2027-01-01T00:00:00.000Z',
            updatedAt: '2027-01-01T00:00:00.000Z',
          },
        ],
      };

      const envelope = await encryptVault(payload, encryptionKey, {
        userId: 'user-1',
        vaultVersion: 1,
      });

      // 1. Tampered ciphertext
      await expect(
        decryptVault(
          { ...envelope, ciphertext: flipFirstByte(envelope.ciphertext) },
          encryptionKey,
        ),
      ).rejects.toThrow();

      // 2. Tampered IV
      await expect(
        decryptVault({ ...envelope, iv: flipFirstByte(envelope.iv) }, encryptionKey),
      ).rejects.toThrow();

      // 3. Tampered AAD
      await expect(
        decryptVault({ ...envelope, aad: flipFirstByte(envelope.aad) }, encryptionKey),
      ).rejects.toThrow();

      // 4. Mismatched expected AAD context (anti-rollback / anti-swap)
      await expect(
        decryptVault(envelope, encryptionKey, { userId: 'user-2', vaultVersion: 1 }),
      ).rejects.toThrow(/AAD mismatch/);

      // 5. Wrong encryption key
      await expect(decryptVault(envelope, wrongKey)).rejects.toThrow();

      // 6. Invalid IV length
      const badIv = toBase64Url(new Uint8Array(16));
      await expect(decryptVault({ ...envelope, iv: badIv }, encryptionKey)).rejects.toThrow(
        /Invalid IV length/,
      );

      // 7. Unsupported version
      const futureEnvelope = {
        ...envelope,
        version: 2,
      } as unknown as EncryptedVaultEnvelopeV1;
      await expect(decryptVault(futureEnvelope, encryptionKey)).rejects.toThrow(
        /Unsupported encrypted envelope version/,
      );
    });
  });
});
