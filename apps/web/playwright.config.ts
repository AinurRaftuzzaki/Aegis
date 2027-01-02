import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL: 'http://localhost:3000',
    trace: 'on-first-retry',
  },
  ...(process.env['AEGIS_E2E_EXTERNAL_SERVERS']
    ? {}
    : {
        webServer: [
          {
            command: 'node ../api/dist/index.js',
            port: 4000,
            reuseExistingServer: false,
            env: {
              API_PORT: '4000',
              API_HOST: '127.0.0.1',
              CORS_ORIGIN: 'http://localhost:3000',
              DATABASE_URL: ':memory:',
            },
          },
          {
            command: 'node ../../node_modules/next/dist/bin/next start -p 3000',
            port: 3000,
            reuseExistingServer: false,
          },
        ],
      }),
});
