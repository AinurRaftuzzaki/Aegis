import { argon2id } from 'hash-wasm';
import {
  AUTH_KEY_INFO,
  DEFAULT_ARGON2ID_PARAMS,
  USER_SALT_LENGTH_BYTES,
  VAULT_ENCRYPTION_INFO,
  type Argon2idParams,
} from '@aegis/shared';
import { toBase64Url, utf8Encode, zeroize } from './encoding';

export interface DerivedKeys {
  encryptionKey: CryptoKey;
  authKey: string;
}

function getSubtleCrypto(): SubtleCrypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is not available in this environment');
  }
  return globalThis.crypto.subtle;
}

export function generateSalt(
  lengthBytes: number = USER_SALT_LENGTH_BYTES,
): Uint8Array<ArrayBuffer> {
  if (lengthBytes < 16) {
    throw new Error('Salt length must be at least 16 bytes');
  }
  const buffer = new ArrayBuffer(lengthBytes);
  const salt = new Uint8Array(buffer);
  globalThis.crypto.getRandomValues(salt);
  return salt;
}

export async function deriveMasterIkm(
  masterPassword: string,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Promise<Uint8Array<ArrayBuffer>> {
  if (masterPassword.length === 0) {
    throw new Error('Master password must not be empty');
  }
  if (salt.byteLength < 8) {
    throw new Error('Salt must be at least 8 bytes');
  }

  const raw = await argon2id({
    password: masterPassword,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memorySize,
    hashLength: params.hashLength,
    outputType: 'binary',
  });

  const buffer = new ArrayBuffer(raw.byteLength);
  const result = new Uint8Array(buffer);
  result.set(raw);
  raw.fill(0);
  return result;
}

export async function deriveHkdfRaw(
  ikm: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  info: string,
  lengthBytes: number = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = getSubtleCrypto();
  const baseKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: utf8Encode(info),
    },
    baseKey,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

export async function deriveKeysFromIkm(
  ikm: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
): Promise<DerivedKeys> {
  const subtle = getSubtleCrypto();
  const baseKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey', 'deriveBits']);

  const encryptionKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: utf8Encode(VAULT_ENCRYPTION_INFO),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false, // Non-extractable: encryption key cannot be exported from Web Crypto
    ['encrypt', 'decrypt'],
  );

  const authBits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: utf8Encode(AUTH_KEY_INFO),
    },
    baseKey,
    256,
  );

  const authBytes = new Uint8Array(authBits);
  try {
    return {
      encryptionKey,
      authKey: toBase64Url(authBytes),
    };
  } finally {
    zeroize(authBytes);
  }
}

export async function deriveKeys(
  masterPassword: string,
  salt: Uint8Array<ArrayBuffer>,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Promise<DerivedKeys> {
  const ikm = await deriveMasterIkm(masterPassword, salt, params);
  try {
    return await deriveKeysFromIkm(ikm, salt);
  } finally {
    zeroize(ikm);
  }
}
