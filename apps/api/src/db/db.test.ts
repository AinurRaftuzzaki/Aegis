import { describe, expect, it } from 'vitest';
import { DEFAULT_ARGON2ID_PARAMS } from '@aegis/shared';
import { createDatabase } from './connection.js';
import { runMigrations } from './migrations.js';
import { SessionRepository, UserRepository, VaultRepository } from './repositories.js';
import { hashAuthKey, hashSessionToken, verifyAuthKey } from '../security/auth-hash.js';

describe('Database schema, migrations, and repositories', () => {
  it('runs migrations idempotently', async () => {
    const db = await createDatabase(':memory:');
    const secondRun = runMigrations(db);
    expect(secondRun).toEqual([]);

    const rows = db.all<{ version: number; name: string }>(
      'SELECT version, name FROM schema_migrations',
    );
    expect(rows).toEqual([{ version: 1, name: '001_initial_schema' }]);
    db.close();
  });

  it('hashes and verifies auth keys without storing plaintext', async () => {
    const kAuth = 'sample-base64url-auth-key-from-hkdf';
    const hash1 = await hashAuthKey(kAuth);
    const hash2 = await hashAuthKey(kAuth);

    expect(hash1).not.toBe(kAuth);
    expect(hash1).not.toBe(hash2);
    expect(await verifyAuthKey(kAuth, hash1)).toBe(true);
    expect(await verifyAuthKey('wrong-auth-key', hash1)).toBe(false);
  });

  it('creates user with encrypted vault and enforces optimistic version locking', async () => {
    const db = await createDatabase(':memory:');
    const users = new UserRepository(db);
    const vaults = new VaultRepository(db);

    const authKeyHash = await hashAuthKey('client-derived-auth-key');
    const envelopeV1 = JSON.stringify({
      version: 1,
      alg: 'AES-256-GCM',
      iv: 'AAAAAAAAAAAA',
      aad: 'YWVnaXM',
      ciphertext: 'ZW5jcnlwdGVk',
    });

    const { user, vault } = users.createUserWithVault({
      email: 'Alice@Example.com ',
      kdfAlg: 'argon2id',
      kdfSalt: 'c2FsdC0xNi1ieXRlcw',
      kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
      authKeyHash,
      initialEnvelopeJson: envelopeV1,
    });

    expect(user.email).toBe('alice@example.com');
    expect(user.authKeyHash).toBe(authKeyHash);
    expect(vault.version).toBe(1);
    expect(vault.envelopeJson).toBe(envelopeV1);

    // Update succeeds with matching version 1
    const envelopeV2 = JSON.stringify({ ...JSON.parse(envelopeV1), ciphertext: 'dXBkYXRlZA' });
    const updated = vaults.updateIfVersionMatches(user.id, 1, envelopeV2);
    expect(updated?.version).toBe(2);
    expect(updated?.envelopeJson).toBe(envelopeV2);

    // Stale version 1 is rejected (returns null)
    const staleUpdate = vaults.updateIfVersionMatches(user.id, 1, envelopeV1);
    expect(staleUpdate).toBeNull();

    db.close();
  });

  it('manages sessions and revokes all sessions for a user', async () => {
    const db = await createDatabase(':memory:');
    const users = new UserRepository(db);
    const sessions = new SessionRepository(db);

    const { user } = users.createUserWithVault({
      email: 'bob@example.com',
      kdfAlg: 'argon2id',
      kdfSalt: 'c2FsdC0xNi1ieXRlcw',
      kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
      authKeyHash: 'scrypt$16384$8$1$abc$def',
      initialEnvelopeJson: '{}',
    });

    const future = new Date(Date.now() + 3600_000).toISOString();
    const tokenHash1 = hashSessionToken('raw-token-1');
    const tokenHash2 = hashSessionToken('raw-token-2');

    const s1 = sessions.createSession({
      userId: user.id,
      tokenHash: tokenHash1,
      userAgent: 'TestBrowser/1.0',
      ipAddress: '127.0.0.1',
      expiresAt: future,
    });
    sessions.createSession({
      userId: user.id,
      tokenHash: tokenHash2,
      expiresAt: future,
    });

    expect(sessions.findActiveByTokenHash(tokenHash1)?.id).toBe(s1.id);
    expect(sessions.listActiveByUserId(user.id)).toHaveLength(2);

    const revokedCount = sessions.revokeAllForUser(user.id);
    expect(revokedCount).toBe(2);
    expect(sessions.findActiveByTokenHash(tokenHash1)).toBeNull();
    expect(sessions.listActiveByUserId(user.id)).toHaveLength(0);

    db.close();
  });
});
