import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import { APP_NAME, type HealthResponse } from '@aegis/shared';
import { createDatabase, type AegisDatabase } from './db/connection.js';
import { SessionRepository, UserRepository } from './db/repositories.js';
import { registerAuthRoutes } from './routes/auth.js';

export interface BuildAppOptions {
  db?: AegisDatabase | undefined;
  databaseUrl?: string | undefined;
  corsOrigin?: string | undefined;
  authRateLimitMax?: number | undefined;
  authRateLimitWindowMs?: number | undefined;
}

export async function buildApp(options: BuildAppOptions = {}): Promise<FastifyInstance> {
  const ownsDb = !options.db;
  const db = options.db ?? (await createDatabase(options.databaseUrl));

  const app = Fastify({
    logger: {
      level: process.env['NODE_ENV'] === 'test' ? 'silent' : 'info',
      redact: ['req.headers.cookie', 'req.body.kAuth', 'req.body.authKey'],
    },
  });

  await app.register(cookie);
  await app.register(cors, {
    origin: options.corsOrigin ?? process.env['CORS_ORIGIN'] ?? 'http://localhost:3000',
    credentials: true,
  });
  await app.register(rateLimit, {
    global: false,
  });

  const users = new UserRepository(db);
  const sessions = new SessionRepository(db);

  app.get('/health', async (): Promise<HealthResponse> => {
    return {
      status: 'ok',
      service: `${APP_NAME.toLowerCase()}-api`,
      timestamp: new Date().toISOString(),
    };
  });

  await registerAuthRoutes(app, {
    users,
    sessions,
    rateLimitMax: options.authRateLimitMax ?? 20,
    rateLimitWindowMs: options.authRateLimitWindowMs ?? 60_000,
  });

  if (ownsDb) {
    app.addHook('onClose', async () => {
      db.close();
    });
  }

  return app;
}
