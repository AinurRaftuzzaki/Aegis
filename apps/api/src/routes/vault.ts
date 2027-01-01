import type { FastifyInstance } from 'fastify';
import type { EncryptedVaultEnvelopeV1 } from '@aegis/shared';
import type { SessionRepository, UserRepository, VaultRepository } from '../db/repositories.js';
import { updateVaultSchema } from '../schemas/vault.js';
import { authenticateRequest } from '../security/session.js';

export interface VaultRouteOptions {
  users: UserRepository;
  sessions: SessionRepository;
  vaults: VaultRepository;
}

export async function registerVaultRoutes(
  app: FastifyInstance,
  options: VaultRouteOptions,
): Promise<void> {
  const { users, sessions, vaults } = options;

  app.get('/vault', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    const vault = vaults.getByUserId(auth.user.id);
    if (!vault) {
      return reply.code(404).send({
        error: 'VaultNotFound',
        message: 'Encrypted vault not found',
      });
    }

    return reply.code(200).send({
      version: vault.version,
      envelope: JSON.parse(vault.envelopeJson) as EncryptedVaultEnvelopeV1,
      updatedAt: vault.updatedAt,
    });
  });

  app.put('/vault', async (request, reply) => {
    const auth = authenticateRequest(request, sessions, users);
    if (!auth) {
      return reply.code(401).send({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    const parsed = updateVaultSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'ValidationError',
        message: 'Invalid encrypted vault payload',
      });
    }

    const { expectedVersion, envelope } = parsed.data;
    const updated = vaults.updateIfVersionMatches(
      auth.user.id,
      expectedVersion,
      JSON.stringify(envelope),
    );

    if (!updated) {
      const current = vaults.getByUserId(auth.user.id);
      return reply.code(409).send({
        error: 'VersionConflict',
        message: 'Vault was modified elsewhere. Refresh and merge before saving.',
        currentVersion: current?.version ?? null,
        currentEnvelope: current
          ? (JSON.parse(current.envelopeJson) as EncryptedVaultEnvelopeV1)
          : null,
        updatedAt: current?.updatedAt ?? null,
      });
    }

    return reply.code(200).send({
      version: updated.version,
      envelope: JSON.parse(updated.envelopeJson) as EncryptedVaultEnvelopeV1,
      updatedAt: updated.updatedAt,
    });
  });
}
