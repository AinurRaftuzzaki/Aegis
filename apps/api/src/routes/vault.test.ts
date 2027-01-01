import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ARGON2ID_PARAMS, type EncryptedVaultEnvelopeV1 } from '@aegis/shared';
import { buildApp } from '../app.js';
import { SESSION_COOKIE_NAME } from '../security/session.js';

function makeEnvelope(label: string): EncryptedVaultEnvelopeV1 {
  return {
    version: 1,
    alg: 'AES-256-GCM',
    iv: crypto.randomBytes(12).toString('base64url'),
    aad: Buffer.from('aegis:vault:v1', 'utf8').toString('base64url'),
    ciphertext: Buffer.from(`encrypted-${label}-${crypto.randomUUID()}`, 'utf8').toString(
      'base64url',
    ),
  };
}

function extractSessionCookie(setCookieHeader: string | string[] | undefined): string {
  const headers = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : setCookieHeader
      ? [setCookieHeader]
      : [];
  const match = headers.find((h) => h.startsWith(`${SESSION_COOKIE_NAME}=`));
  if (!match) {
    throw new Error('Session cookie missing');
  }
  return match.split(';')[0] ?? '';
}

describe('Vault API', () => {
  it('rejects unauthenticated access to GET /vault and PUT /vault', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });

    const getRes = await app.inject({ method: 'GET', url: '/vault' });
    expect(getRes.statusCode).toBe(401);

    const putRes = await app.inject({
      method: 'PUT',
      url: '/vault',
      payload: { expectedVersion: 1, envelope: makeEnvelope('unauth') },
    });
    expect(putRes.statusCode).toBe(401);

    await app.close();
  });

  it('fetches initial vault, updates with matching version, and rejects stale version with 409', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const initialEnvelope = makeEnvelope('v1');

    const regRes = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: 'vaultuser@example.com',
        kdfAlg: 'argon2id',
        kdfSalt: crypto.randomBytes(16).toString('base64url'),
        kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
        kAuth: crypto.randomBytes(32).toString('base64url'),
        initialVault: initialEnvelope,
      },
    });
    expect(regRes.statusCode).toBe(201);
    const cookie = extractSessionCookie(regRes.headers['set-cookie']);

    // GET /vault
    const getRes = await app.inject({
      method: 'GET',
      url: '/vault',
      headers: { cookie },
    });
    expect(getRes.statusCode).toBe(200);
    expect(getRes.json().version).toBe(1);
    expect(getRes.json().envelope).toEqual(initialEnvelope);

    // PUT /vault with expectedVersion: 1 -> succeeds and bumps to version 2
    const envelopeV2 = makeEnvelope('v2');
    const putRes = await app.inject({
      method: 'PUT',
      url: '/vault',
      headers: { cookie },
      payload: { expectedVersion: 1, envelope: envelopeV2 },
    });
    expect(putRes.statusCode).toBe(200);
    expect(putRes.json().version).toBe(2);
    expect(putRes.json().envelope).toEqual(envelopeV2);

    // PUT /vault with stale expectedVersion: 1 -> 409 VersionConflict
    const staleRes = await app.inject({
      method: 'PUT',
      url: '/vault',
      headers: { cookie },
      payload: { expectedVersion: 1, envelope: makeEnvelope('stale') },
    });
    expect(staleRes.statusCode).toBe(409);
    expect(staleRes.json().error).toBe('VersionConflict');
    expect(staleRes.json().currentVersion).toBe(2);
    expect(staleRes.json().currentEnvelope).toEqual(envelopeV2);

    await app.close();
  });

  it('validates PUT /vault payload with Zod and returns 400 on malformed envelope', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const regRes = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: 'zod@example.com',
        kdfAlg: 'argon2id',
        kdfSalt: crypto.randomBytes(16).toString('base64url'),
        kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
        kAuth: crypto.randomBytes(32).toString('base64url'),
        initialVault: makeEnvelope('v1'),
      },
    });
    const cookie = extractSessionCookie(regRes.headers['set-cookie']);

    const badRes = await app.inject({
      method: 'PUT',
      url: '/vault',
      headers: { cookie },
      payload: {
        expectedVersion: 0,
        envelope: { version: 2, alg: 'AES-256-GCM', iv: 'bad', aad: '', ciphertext: '' },
      },
    });
    expect(badRes.statusCode).toBe(400);
    expect(badRes.json().error).toBe('ValidationError');

    await app.close();
  });
});
