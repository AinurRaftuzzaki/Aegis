export const APP_NAME = 'Aegis';
export const CRYPTO_FORMAT_VERSION = 1;

export interface HealthResponse {
  status: 'ok';
  service: string;
  timestamp: string;
}

export * from './crypto-types.js';
