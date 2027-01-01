import { z } from 'zod';

const base64UrlRegex = /^[A-Za-z0-9_-]+$/;

export const argon2idParamsSchema = z.object({
  memorySize: z.number().int().min(1024).max(524288),
  iterations: z.number().int().min(1).max(20),
  parallelism: z.number().int().min(1).max(8),
  hashLength: z.literal(32),
});

export const encryptedEnvelopeSchema = z.object({
  version: z.literal(1),
  alg: z.literal('AES-256-GCM'),
  iv: z.string().min(16).max(32).regex(base64UrlRegex),
  aad: z.string().min(1).max(512).regex(base64UrlRegex),
  ciphertext: z.string().min(16).max(10_000_000).regex(base64UrlRegex),
});

export const registerSchema = z.object({
  email: z.string().trim().email().max(254),
  kdfAlg: z.literal('argon2id'),
  kdfSalt: z.string().min(20).max(128).regex(base64UrlRegex),
  kdfParams: argon2idParamsSchema,
  kAuth: z.string().min(32).max(128).regex(base64UrlRegex),
  initialVault: encryptedEnvelopeSchema,
});

export const kdfParamsRequestSchema = z.object({
  email: z.string().trim().email().max(254),
});

export const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  kAuth: z.string().min(32).max(128).regex(base64UrlRegex),
});

export const changeMasterPasswordSchema = z.object({
  currentKAuth: z.string().min(32).max(128).regex(base64UrlRegex),
  newKdfSalt: z.string().min(20).max(128).regex(base64UrlRegex),
  newKdfParams: argon2idParamsSchema,
  newKAuth: z.string().min(32).max(128).regex(base64UrlRegex),
  expectedVaultVersion: z.number().int().min(1),
  newEncryptedVault: encryptedEnvelopeSchema,
});
