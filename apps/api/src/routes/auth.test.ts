import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ARGON2ID_PARAMS } from '@aegis/shared';
import { buildApp } from '../app.js';
import { SESSION_COOKIE_NAME } from '../security/session.js';

function createRegisterPayload(email: string) {
  return {
    email,
    kdfAlg: 'argon2id' as const,
    kdfSalt: crypto.randomBytes(16).toString('base64url'),
    kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
    kAuth: crypto.randomBytes(32).toString('base64url'),
    initialVault: {
      version: 1 as const,
      alg: 'AES-256-GCM' as const,
      iv: crypto.randomBytes(12).toString('base64url'),
      aad: Buffer.from('aegis:vault:v1', 'utf8').toString('base64url'),
      ciphertext: crypto.randomBytes(32).toString('base64url'),
    },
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
    throw new Error('Session cookie not found in Set-Cookie header');
  }
  return match;
}

describe('Auth API', () => {
  it('registers user, sets HttpOnly SameSite=Strict cookie, and rejects duplicate email', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const payload = createRegisterPayload('Alice@Example.com');

    const res = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload,
    });

    expect(res.statusCode).toBe(201);
    const body = res.json();
    expect(body.user.email).toBe('alice@example.com');
    expect(body.vaultVersion).toBe(1);

    const cookieHeader = extractSessionCookie(res.headers['set-cookie']);
    expect(cookieHeader).toContain('HttpOnly');
    expect(cookieHeader).toContain('SameSite=Strict');

    // Duplicate email rejected with 409
    const dupRes = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload,
    });
    expect(dupRes.statusCode).toBe(409);

    await app.close();
  });

  it('returns real KDF params for existing user and deterministic fake salt for unknown email', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const payload = createRegisterPayload('user@example.com');

    await app.inject({ method: 'POST', url: '/auth/register', payload });

    const knownRes = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'user@example.com' },
    });
    expect(knownRes.statusCode).toBe(200);
    expect(knownRes.json().kdfSalt).toBe(payload.kdfSalt);

    const unknownRes1 = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'nobody@example.com' },
    });
    const unknownRes2 = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'nobody@example.com' },
    });
    expect(unknownRes1.statusCode).toBe(200);
    expect(unknownRes1.json().kdfSalt).toBe(unknownRes2.json().kdfSalt);
    expect(unknownRes1.json().kdfSalt).not.toBe(payload.kdfSalt);

    await app.close();
  });

  it('logs in, authenticates /auth/me, and revokes session on logout', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const payload = createRegisterPayload('bob@example.com');
    await app.inject({ method: 'POST', url: '/auth/register', payload });

    const loginRes = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'bob@example.com', kAuth: payload.kAuth },
    });
    expect(loginRes.statusCode).toBe(200);

    const cookiePair = extractSessionCookie(loginRes.headers['set-cookie']).split(';')[0] ?? '';

    const meRes = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { cookie: cookiePair },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().user.email).toBe('bob@example.com');

    const logoutRes = await app.inject({
      method: 'POST',
      url: '/auth/logout',
      headers: { cookie: cookiePair },
    });
    expect(logoutRes.statusCode).toBe(200);

    const meAfterLogout = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { cookie: cookiePair },
    });
    expect(meAfterLogout.statusCode).toBe(401);

    await app.close();
  });

  it('locks account temporarily after 5 consecutive failed logins', async () => {
    const app = await buildApp({ databaseUrl: ':memory:', authRateLimitMax: 50 });
    const payload = createRegisterPayload('locktest@example.com');
    await app.inject({ method: 'POST', url: '/auth/register', payload });

    const wrongKAuth = crypto.randomBytes(32).toString('base64url');
    for (let i = 0; i < 4; i++) {
      const failRes = await app.inject({
        method: 'POST',
        url: '/auth/login',
        payload: { email: 'locktest@example.com', kAuth: wrongKAuth },
      });
      expect(failRes.statusCode).toBe(401);
    }

    // 5th failure triggers lockout (429)
    const fifthFail = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'locktest@example.com', kAuth: wrongKAuth },
    });
    expect(fifthFail.statusCode).toBe(429);
    expect(fifthFail.json().error).toBe('AccountLocked');

    // Even valid kAuth is blocked while locked
    const lockedValidAttempt = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'locktest@example.com', kAuth: payload.kAuth },
    });
    expect(lockedValidAttempt.statusCode).toBe(429);

    await app.close();
  });

  it('enforces rate limiting on auth endpoints', async () => {
    const app = await buildApp({
      databaseUrl: ':memory:',
      authRateLimitMax: 2,
      authRateLimitWindowMs: 60_000,
    });

    const r1 = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'a@example.com' },
    });
    const r2 = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'b@example.com' },
    });
    const r3 = await app.inject({
      method: 'POST',
      url: '/auth/kdf-params',
      payload: { email: 'c@example.com' },
    });

    expect(r1.statusCode).toBe(200);
    expect(r2.statusCode).toBe(200);
    expect(r3.statusCode).toBe(429);

    await app.close();
  });

  it('lists active sessions, revokes all on logout-all, and changes master password', async () => {
    const app = await buildApp({ databaseUrl: ':memory:', authRateLimitMax: 50 });
    const payload = createRegisterPayload('rotate@example.com');
    const regRes = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload,
    });
    expect(regRes.statusCode).toBe(201);
    const cookie1 = extractSessionCookie(regRes.headers['set-cookie']).split(';')[0] ?? '';

    const sessionsRes = await app.inject({
      method: 'GET',
      url: '/auth/sessions',
      headers: { cookie: cookie1 },
    });
    expect(sessionsRes.statusCode).toBe(200);
    expect(sessionsRes.json().sessions).toHaveLength(1);
    expect(sessionsRes.json().sessions[0].isCurrent).toBe(true);

    // Change master password with wrong currentKAuth -> 401
    const newKAuth = crypto.randomBytes(32).toString('base64url');
    const newSalt = crypto.randomBytes(16).toString('base64url');
    const wrongChange = await app.inject({
      method: 'POST',
      url: '/auth/change-master-password',
      headers: { cookie: cookie1 },
      payload: {
        currentKAuth: crypto.randomBytes(32).toString('base64url'),
        newKdfSalt: newSalt,
        newKdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
        newKAuth,
        expectedVaultVersion: 1,
        newEncryptedVault: payload.initialVault,
      },
    });
    expect(wrongChange.statusCode).toBe(401);

    // Change master password with valid currentKAuth -> 200 and bumps version
    const goodChange = await app.inject({
      method: 'POST',
      url: '/auth/change-master-password',
      headers: { cookie: cookie1 },
      payload: {
        currentKAuth: payload.kAuth,
        newKdfSalt: newSalt,
        newKdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
        newKAuth,
        expectedVaultVersion: 1,
        newEncryptedVault: payload.initialVault,
      },
    });
    expect(goodChange.statusCode).toBe(200);
    expect(goodChange.json().vaultVersion).toBe(2);

    const cookie2 = extractSessionCookie(goodChange.headers['set-cookie']).split(';')[0] ?? '';

    // Old session cookie1 was revoked
    const oldMe = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { cookie: cookie1 },
    });
    expect(oldMe.statusCode).toBe(401);

    // Logout all devices revokes cookie2
    const logoutAllRes = await app.inject({
      method: 'POST',
      url: '/auth/logout-all',
      headers: { cookie: cookie2 },
    });
    expect(logoutAllRes.statusCode).toBe(200);

    const meAfterAll = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { cookie: cookie2 },
    });
    expect(meAfterAll.statusCode).toBe(401);

    await app.close();
  });
});
