import Fastify, { type FastifyInstance } from 'fastify';
import { APP_NAME, type HealthResponse } from '@aegis/shared';

export function buildApp(): FastifyInstance {
  const app = Fastify({
    logger: {
      level: process.env['NODE_ENV'] === 'test' ? 'silent' : 'info',
    },
  });

  app.get('/health', async (): Promise<HealthResponse> => {
    return {
      status: 'ok',
      service: `${APP_NAME.toLowerCase()}-api`,
      timestamp: new Date().toISOString(),
    };
  });

  return app;
}
