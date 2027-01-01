export type KdfAlgorithm = 'argon2id';

export interface Argon2idParams {
  memorySize: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

export const DEFAULT_ARGON2ID_PARAMS: Readonly<Argon2idParams> = {
  memorySize: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

export const VAULT_ENCRYPTION_INFO = 'aegis:vault-enc:v1';
export const AUTH_KEY_INFO = 'aegis:auth:v1';
export const AES_GCM_IV_LENGTH_BYTES = 12;
export const USER_SALT_LENGTH_BYTES = 16;

export interface EncryptedVaultEnvelopeV1 {
  version: 1;
  alg: 'AES-256-GCM';
  iv: string;
  aad: string;
  ciphertext: string;
}

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url?: string | undefined;
  notes?: string | undefined;
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

export interface VaultPayloadV1 {
  version: 1;
  updatedAt: string;
  entries: VaultEntry[];
}

export interface EncryptedBackupV1 {
  format: 'aegis-backup-v1';
  kdf: KdfAlgorithm;
  kdfParams: Argon2idParams;
  salt: string;
  envelope: EncryptedVaultEnvelopeV1;
}
