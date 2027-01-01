import { describe, expect, it } from 'vitest';
import { buildApp } from './app.js';

describe('API health endpoint', () => {
  it('returns status ok on GET /health', async () => {
    const app = await buildApp({ databaseUrl: ':memory:' });
    const response = await app.inject({
      method: 'GET',
      url: '/health',
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(response.headers['x-frame-options']).toBe('DENY');
    expect(response.headers['referrer-policy']).toBe('no-referrer');
    expect(response.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    const body = response.json();
    expect(body.status).toBe('ok');
    expect(body.service).toBe('aegis-api');
    expect(typeof body.timestamp).toBe('string');

    await app.close();
  });
});
