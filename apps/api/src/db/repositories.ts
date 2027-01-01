import crypto from 'node:crypto';
import type { Argon2idParams, KdfAlgorithm } from '@aegis/shared';
import type { AegisDatabase } from './connection.js';

export interface UserRecord {
  id: string;
  email: string;
  kdfAlg: KdfAlgorithm;
  kdfSalt: string;
  kdfParams: Argon2idParams;
  authKeyHash: string;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface VaultRecord {
  userId: string;
  version: number;
  envelopeJson: string;
  updatedAt: string;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revokedAt: string | null;
}

type UserRow = {
  id: string;
  email: string;
  kdf_alg: string;
  kdf_salt: string;
  kdf_params_json: string;
  auth_key_hash: string;
  failed_login_attempts: number;
  locked_until: string | null;
  created_at: string;
  updated_at: string;
};

type VaultRow = {
  user_id: string;
  version: number;
  envelope_json: string;
  updated_at: string;
};

type SessionRow = {
  id: string;
  user_id: string;
  token_hash: string;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  revoked_at: string | null;
};

function mapUserRow(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    kdfAlg: row.kdf_alg as KdfAlgorithm,
    kdfSalt: row.kdf_salt,
    kdfParams: JSON.parse(row.kdf_params_json) as Argon2idParams,
    authKeyHash: row.auth_key_hash,
    failedLoginAttempts: row.failed_login_attempts,
    lockedUntil: row.locked_until,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapVaultRow(row: VaultRow): VaultRecord {
  return {
    userId: row.user_id,
    version: row.version,
    envelopeJson: row.envelope_json,
    updatedAt: row.updated_at,
  };
}

function mapSessionRow(row: SessionRow): SessionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    userAgent: row.user_agent,
    ipAddress: row.ip_address,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export class UserRepository {
  constructor(private readonly db: AegisDatabase) {}

  findByEmail(email: string): UserRecord | null {
    const row = this.db.get<UserRow>('SELECT * FROM users WHERE email = ?', [
      normalizeEmail(email),
    ]);
    return row ? mapUserRow(row) : null;
  }

  findById(id: string): UserRecord | null {
    const row = this.db.get<UserRow>('SELECT * FROM users WHERE id = ?', [id]);
    return row ? mapUserRow(row) : null;
  }

  createUserWithVault(input: {
    id?: string | undefined;
    email: string;
    kdfAlg: KdfAlgorithm;
    kdfSalt: string;
    kdfParams: Argon2idParams;
    authKeyHash: string;
    initialEnvelopeJson: string;
  }): { user: UserRecord; vault: VaultRecord } {
    const now = new Date().toISOString();
    const userId = input.id ?? crypto.randomUUID();
    const normalizedEmail = normalizeEmail(input.email);

    this.db.transaction(() => {
      this.db.run(
        `INSERT INTO users (
          id, email, kdf_alg, kdf_salt, kdf_params_json, auth_key_hash,
          failed_login_attempts, locked_until, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
        [
          userId,
          normalizedEmail,
          input.kdfAlg,
          input.kdfSalt,
          JSON.stringify(input.kdfParams),
          input.authKeyHash,
          now,
          now,
        ],
      );

      this.db.run(
        `INSERT INTO vaults (user_id, version, envelope_json, updated_at)
         VALUES (?, 1, ?, ?)`,
        [userId, input.initialEnvelopeJson, now],
      );
    });

    const user = this.findById(userId);
    const vaultRow = this.db.get<VaultRow>('SELECT * FROM vaults WHERE user_id = ?', [userId]);

    if (!user || !vaultRow) {
      throw new Error('Failed to load newly created user and vault');
    }

    return { user, vault: mapVaultRow(vaultRow) };
  }

  recordFailedLogin(userId: string, lockedUntil: string | null): void {
    const now = new Date().toISOString();
    this.db.run(
      `UPDATE users
       SET failed_login_attempts = failed_login_attempts + 1,
           locked_until = ?,
           updated_at = ?
       WHERE id = ?`,
      [lockedUntil, now, userId],
    );
  }

  resetFailedLogin(userId: string): void {
    const now = new Date().toISOString();
    this.db.run(
      `UPDATE users
       SET failed_login_attempts = 0,
           locked_until = NULL,
           updated_at = ?
       WHERE id = ?`,
      [now, userId],
    );
  }

  updateMasterCredentialsAndVault(input: {
    userId: string;
    kdfSalt: string;
    kdfParams: Argon2idParams;
    authKeyHash: string;
    expectedVaultVersion: number;
    newEnvelopeJson: string;
  }): VaultRecord | null {
    const now = new Date().toISOString();

    return this.db.transaction((): VaultRecord | null => {
      const vaultUpdate = this.db.run(
        `UPDATE vaults
         SET version = version + 1,
             envelope_json = ?,
             updated_at = ?
         WHERE user_id = ? AND version = ?`,
        [input.newEnvelopeJson, now, input.userId, input.expectedVaultVersion],
      );

      if (vaultUpdate.changes === 0) {
        return null;
      }

      this.db.run(
        `UPDATE users
         SET kdf_salt = ?,
             kdf_params_json = ?,
             auth_key_hash = ?,
             updated_at = ?
         WHERE id = ?`,
        [input.kdfSalt, JSON.stringify(input.kdfParams), input.authKeyHash, now, input.userId],
      );

      const updated = this.db.get<VaultRow>('SELECT * FROM vaults WHERE user_id = ?', [
        input.userId,
      ]);

      return updated ? mapVaultRow(updated) : null;
    });
  }
}

export class VaultRepository {
  constructor(private readonly db: AegisDatabase) {}

  getByUserId(userId: string): VaultRecord | null {
    const row = this.db.get<VaultRow>('SELECT * FROM vaults WHERE user_id = ?', [userId]);
    return row ? mapVaultRow(row) : null;
  }

  updateIfVersionMatches(
    userId: string,
    expectedVersion: number,
    newEnvelopeJson: string,
  ): VaultRecord | null {
    const now = new Date().toISOString();
    const result = this.db.run(
      `UPDATE vaults
       SET version = version + 1,
           envelope_json = ?,
           updated_at = ?
       WHERE user_id = ? AND version = ?`,
      [newEnvelopeJson, now, userId, expectedVersion],
    );

    if (result.changes === 0) {
      return null;
    }

    return this.getByUserId(userId);
  }
}

export class SessionRepository {
  constructor(private readonly db: AegisDatabase) {}

  createSession(input: {
    id?: string | undefined;
    userId: string;
    tokenHash: string;
    userAgent?: string | null | undefined;
    ipAddress?: string | null | undefined;
    expiresAt: string;
  }): SessionRecord {
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.db.run(
      `INSERT INTO sessions (
        id, user_id, token_hash, user_agent, ip_address, created_at, last_seen_at, expires_at, revoked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      [
        id,
        input.userId,
        input.tokenHash,
        input.userAgent ?? null,
        input.ipAddress ?? null,
        now,
        now,
        input.expiresAt,
      ],
    );

    const row = this.db.get<SessionRow>('SELECT * FROM sessions WHERE id = ?', [id]);
    if (!row) {
      throw new Error('Failed to load newly created session');
    }
    return mapSessionRow(row);
  }

  findActiveByTokenHash(tokenHash: string): SessionRecord | null {
    const now = new Date().toISOString();
    const row = this.db.get<SessionRow>(
      `SELECT * FROM sessions
       WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
      [tokenHash, now],
    );
    return row ? mapSessionRow(row) : null;
  }

  touchSession(sessionId: string): void {
    const now = new Date().toISOString();
    this.db.run('UPDATE sessions SET last_seen_at = ? WHERE id = ?', [now, sessionId]);
  }

  listActiveByUserId(userId: string): SessionRecord[] {
    const now = new Date().toISOString();
    const rows = this.db.all<SessionRow>(
      `SELECT * FROM sessions
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY last_seen_at DESC`,
      [userId, now],
    );
    return rows.map(mapSessionRow);
  }

  revokeSession(sessionId: string, userId: string): boolean {
    const now = new Date().toISOString();
    const result = this.db.run(
      `UPDATE sessions
       SET revoked_at = ?
       WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
      [now, sessionId, userId],
    );
    return result.changes > 0;
  }

  revokeAllForUser(userId: string): number {
    const now = new Date().toISOString();
    const result = this.db.run(
      `UPDATE sessions
       SET revoked_at = ?
       WHERE user_id = ? AND revoked_at IS NULL`,
      [now, userId],
    );
    return result.changes;
  }
}
