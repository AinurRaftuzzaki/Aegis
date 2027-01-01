import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { hashSessionToken } from './auth-hash.js';
import type {
  SessionRecord,
  SessionRepository,
  UserRecord,
  UserRepository,
} from '../db/repositories.js';

export const SESSION_COOKIE_NAME = 'aegis_session';
export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export function setSessionCookie(reply: FastifyReply, rawToken: string): void {
  reply.setCookie(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env['NODE_ENV'] === 'production',
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
  });
}

export function clearSessionCookie(reply: FastifyReply): void {
  reply.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env['NODE_ENV'] === 'production',
    path: '/',
  });
}

export interface AuthenticatedContext {
  session: SessionRecord;
  user: UserRecord;
}

export function authenticateRequest(
  request: FastifyRequest,
  sessions: SessionRepository,
  users: UserRepository,
): AuthenticatedContext | null {
  const rawToken = request.cookies[SESSION_COOKIE_NAME];
  if (!rawToken) {
    return null;
  }

  const tokenHash = hashSessionToken(rawToken);
  const session = sessions.findActiveByTokenHash(tokenHash);
  if (!session) {
    return null;
  }

  const user = users.findById(session.userId);
  if (!user) {
    return null;
  }

  sessions.touchSession(session.id);
  return { session, user };
}
