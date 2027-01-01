import {
  AES_GCM_IV_LENGTH_BYTES,
  CRYPTO_FORMAT_VERSION,
  type EncryptedVaultEnvelopeV1,
  type VaultPayloadV1,
} from '@aegis/shared';
import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './encoding';

export interface VaultAadContext {
  userId?: string | undefined;
  vaultVersion?: number | undefined;
}

function getSubtleCrypto(): SubtleCrypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is not available in this environment');
  }
  return globalThis.crypto.subtle;
}

export function buildVaultAad(context?: VaultAadContext): string {
  const parts = [`aegis:vault:v${CRYPTO_FORMAT_VERSION}`];
  if (context?.userId) {
    parts.push(context.userId);
  }
  if (context?.vaultVersion !== undefined) {
    parts.push(String(context.vaultVersion));
  }
  return parts.join(':');
}

export function generateAesGcmIv(): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(AES_GCM_IV_LENGTH_BYTES);
  const iv = new Uint8Array(buffer);
  globalThis.crypto.getRandomValues(iv);
  return iv;
}

export async function encryptVault(
  payload: VaultPayloadV1,
  encryptionKey: CryptoKey,
  aadContext?: VaultAadContext,
): Promise<EncryptedVaultEnvelopeV1> {
  if (payload.version !== CRYPTO_FORMAT_VERSION) {
    throw new Error(`Unsupported vault payload version: ${String(payload.version)}`);
  }

  const subtle = getSubtleCrypto();
  const iv = generateAesGcmIv();
  const aadString = buildVaultAad(aadContext);
  const aadBytes = utf8Encode(aadString);
  const plaintextBytes = utf8Encode(JSON.stringify(payload));

  try {
    const encryptedBuffer = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aadBytes,
        tagLength: 128,
      },
      encryptionKey,
      plaintextBytes,
    );

    return {
      version: CRYPTO_FORMAT_VERSION,
      alg: 'AES-256-GCM',
      iv: toBase64Url(iv),
      aad: toBase64Url(aadBytes),
      ciphertext: toBase64Url(new Uint8Array(encryptedBuffer)),
    };
  } finally {
    plaintextBytes.fill(0);
  }
}

export async function decryptVault(
  envelope: EncryptedVaultEnvelopeV1,
  encryptionKey: CryptoKey,
  expectedAadContext?: VaultAadContext,
): Promise<VaultPayloadV1> {
  if (envelope.version !== CRYPTO_FORMAT_VERSION) {
    throw new Error(`Unsupported encrypted envelope version: ${String(envelope.version)}`);
  }
  if (envelope.alg !== 'AES-256-GCM') {
    throw new Error(`Unsupported encryption algorithm: ${String(envelope.alg)}`);
  }

  const iv = fromBase64Url(envelope.iv);
  if (iv.byteLength !== AES_GCM_IV_LENGTH_BYTES) {
    throw new Error(`Invalid IV length: expected ${AES_GCM_IV_LENGTH_BYTES} bytes`);
  }

  const aadBytes = fromBase64Url(envelope.aad);
  if (expectedAadContext !== undefined) {
    const expectedAad = buildVaultAad(expectedAadContext);
    if (utf8Decode(aadBytes) !== expectedAad) {
      throw new Error('Vault AAD mismatch: context does not match expected user/version');
    }
  }

  const ciphertext = fromBase64Url(envelope.ciphertext);
  const subtle = getSubtleCrypto();

  const decryptedBuffer = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aadBytes,
      tagLength: 128,
    },
    encryptionKey,
    ciphertext,
  );

  const decryptedBytes = new Uint8Array(decryptedBuffer);
  try {
    const parsed = JSON.parse(utf8Decode(decryptedBytes)) as VaultPayloadV1;
    if (parsed.version !== CRYPTO_FORMAT_VERSION || !Array.isArray(parsed.entries)) {
      throw new Error('Invalid decrypted vault payload structure');
    }
    return parsed;
  } finally {
    decryptedBytes.fill(0);
  }
}
