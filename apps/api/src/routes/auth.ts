import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { DEFAULT_ARGON2ID_PARAMS } from '@aegis/shared';
import {
  changeMasterPasswordSchema,
  kdfParamsRequestSchema,
  loginSchema,
  registerSchema,
} from '../schemas/auth.js';
import { normalizeEmail, type SessionRepository, type UserRepository } from '../db/repositories.js';
import { hashAuthKey, hashSessionToken, verifyAuthKey } from '../security/auth-hash.js';
import {
  authenticateRequest,
  clearSessionCookie,
  generateSessionToken,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  setSessionCookie,
} from '../security/session.js';

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 5 * 60 * 1000;
const DUMMY_SCRYPT_HASH =
  'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export interface AuthRouteOptions {
  users: UserRepository;
  sessions: SessionRepository;
  rateLimitMax: number;
  rateLimitWindowMs: number;
}

function deriveDeterministicFakeSalt(email: string): string {
  const secret = process.env['SESSION_SECRET'] ?? 'aegis-dev-ephemeral-kdf-secret';
  const digest = crypto
    .createHmac('sha256', secret)
    .update(normalizeEmail(email))
    .digest()
    .subarray(0, 16);
  return digest.toString('base64url');
}

export async function registerAuthRoutes(
  app: FastifyInstance,
  options: AuthRouteOptions,
): Promise<void> {
  const { users, sessions, rateLimitMax, rateLimitWindowMs } = options;

  const authRateLimitConfig = {
    rateLimit: {
      max: rateLimitMax,
      timeWindow: rateLimitWindowMs,
    },
  };

  app.post('/auth/register', { config: authRateLimitConfig }, async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'ValidationError',
        message: 'Invalid registration payload',
      });
    }

    const { email, kdfAlg, kdfSalt, kdfParams, kAuth, initialVault } = parsed.data;
    const existing = users.findByEmail(email);
    if (existing) {
      return reply.code(409).send({
        error: 'EmailAlreadyExists',
        message: 'An account with this email already exists',
      });
    }

    const authKeyHash = await hashAuthKey(kAuth);
    const { user, vault } = users.createUserWithVault({
      email,
      kdfAlg,
      kdfSalt,
      kdfParams,
      authKeyHash,
      initialEnvelopeJson: JSON.stringify(initialVault),
    });

    const rawToken = generateSessionToken();
    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
    const session = sessions.createSession({
      userId: user.id,
      tokenHash: hashSessionToken(rawToken),
      userAgent: request.headers['user-agent'] ?? null,
      ipAddress: request.ip,
      expiresAt,
    });

    setSessionCookie(reply, rawToken);

    return reply.code(201).send({
      user: {
        id: user.id,
        email: user.email,
        kdfAlg: user.kdfAlg,
        kdfSalt: user.kdfSalt,
        kdfParams: user.kdfParams,
      },
      vaultVersion: vault.version,
      sessionId: session.id,
    });
  });

  app.post('/auth/kdf-params', { config: authRateLimitConfig }, async (request, reply) => {
    const parsed = kdfParamsRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'ValidationError',
        message: 'Invalid email',
      });
    }

    const user = users.findByEmail(parsed.data.email);
    if (!user) {
      // Return deterministic fake salt to prevent trivial account enumeration
      return reply.code(200).send({
        kdfAlg: 'argon2id',
        kdfSalt: deriveDeterministicFakeSalt(parsed.data.email),
        kdfParams: DEFAULT_ARGON2ID_PARAMS,
      });
    }

    return reply.code(200).send({
      kdfAlg: user.kdfAlg,
      kdfSalt: user.kdfSalt,
      kdfParams: user.kdfParams,
    });
  });

  app.post('/auth/login', { config: authRateLimitConfig }, async (request, reply) => {
    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'ValidationError',
        message: 'Invalid login payload',
      });
    }

    const { email, kAuth } = parsed.data;
    const user = users.findByEmail(email);

    if (!user) {
      // Equalize timing with scrypt verification to prevent email enumeration via response latency
      await verifyAuthKey(kAuth, DUMMY_SCRYPT_HASH);
      return reply.code(401).send({
        error: 'InvalidCredentials',
        message: 'Invalid email or master password',
      });
    }

    if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
      return reply.code(429).send({
        error: 'AccountLocked',
        message: 'Too many failed login attempts. Please try again later.',
        lockedUntil: user.lockedUntil,
      });
    }

    const isValid = await verifyAuthKey(kAuth, user.authKeyHash);
    if (!isValid) {
      const nextAttempts = user.failedLoginAttempts + 1;
      const lockedUntil =
        nextAttempts >= MAX_FAILED_LOGIN_ATTEMPTS
          ? new Date(Date.now() + LOCKOUT_DURATION_MS).toISOString()
          : null;
      users.recordFailedLogin(user.id, lockedUntil);

      if (lockedUntil) {
        return reply.code(429).send({
          error: 'AccountLocked',
          message: 'Too many failed login attempts. Please try again later.',
          lockedUntil,
        });
      }

      return reply.code(401).send({
        error: 'InvalidCredentials',
        message: 'Invalid email or master password',
      });
    }

    if (user.failedLoginAttempts > 0 || user.lockedUntil !== null) {
      users.resetFailedLogin(user.id);
    }

    const rawToken = generateSessionToken();
    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
    const session = sessions.createSession({
      userId: user.id,
      tokenHash: hashSessionToken(rawToken),
      userAgent: request.headers['user-agent'] ?? null,
      ipAddress: request.ip,
      expiresAt,
    });

    setSessionCookie(reply, rawToken);

    return reply.code(200).send({
      user: {
        id: user.id,
        email: user.email,
      },
      sessionId: session.id,
    });
  });

  app.post('/auth/logout', async (request, reply) => {
    const rawToken = request.cookies[SESSION_COOKIE_NAME];
    if (rawToken) {
      const session = sessions.findActiveByTokenHash(hashSessionToken(rawToken));
      if (session) {
        sessions.revokeSession(session.id, session.userId);
      }
    }
    clearSessionCookie(reply);
    return reply.code(200).send({ ok: true });
  });

  app.get('/auth/me', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    return reply.code(200).send({
      user: {
        id: auth.user.id,
        email: auth.user.email,
        kdfAlg: auth.user.kdfAlg,
        kdfSalt: auth.user.kdfSalt,
        kdfParams: auth.user.kdfParams,
      },
      sessionId: auth.session.id,
    });
  });

  app.get('/auth/sessions', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    const active = sessions.listActiveByUserId(auth.user.id);
    return reply.code(200).send({
      sessions: active.map((s) => ({
        id: s.id,
        userAgent: s.userAgent,
        ipAddress: s.ipAddress,
        createdAt: s.createdAt,
        lastSeenAt: s.lastSeenAt,
        expiresAt: s.expiresAt,
        isCurrent: s.id === auth.session.id,
      })),
    });
  });

  app.post('/auth/logout-all', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    const revokedCount = sessions.revokeAllForUser(auth.user.id);
    clearSessionCookie(reply);
    return reply.code(200).send({ ok: true, revokedCount });
  });

  app.post('/auth/change-master-password', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    const parsed = changeMasterPasswordSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'ValidationError',
        message: 'Invalid master password change payload',
      });
    }

    const {
      currentKAuth,
      newKdfSalt,
      newKdfParams,
      newKAuth,
      expectedVaultVersion,
      newEncryptedVault,
    } = parsed.data;

    const validCurrent = await verifyAuthKey(currentKAuth, auth.user.authKeyHash);
    if (!validCurrent) {
      return reply.code(401).send({
        error: 'InvalidCredentials',
        message: 'Current master password is incorrect',
      });
    }

    const newAuthKeyHash = await hashAuthKey(newKAuth);
    const updatedVault = users.updateMasterCredentialsAndVault({
      userId: auth.user.id,
      kdfSalt: newKdfSalt,
      kdfParams: newKdfParams,
      authKeyHash: newAuthKeyHash,
      expectedVaultVersion,
      newEnvelopeJson: JSON.stringify(newEncryptedVault),
    });

    if (!updatedVault) {
      return reply.code(409).send({
        error: 'VersionConflict',
        message: 'Vault version conflict. Reload vault before changing master password.',
      });
    }

    // Revoke all previous sessions and issue a fresh session cookie for this device
    sessions.revokeAllForUser(auth.user.id);
    const rawToken = generateSessionToken();
    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
    const newSession = sessions.createSession({
      userId: auth.user.id,
      tokenHash: hashSessionToken(rawToken),
      userAgent: request.headers['user-agent'] ?? null,
      ipAddress: request.ip,
      expiresAt,
    });
    setSessionCookie(reply, rawToken);

    return reply.code(200).send({
      ok: true,
      vaultVersion: updatedVault.version,
      sessionId: newSession.id,
    });
  });
}
