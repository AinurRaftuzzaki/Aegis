import { describe, expect, it } from 'vitest';
import { APP_NAME, CRYPTO_FORMAT_VERSION } from './index.js';

describe('@aegis/shared', () => {
  it('exports expected constants', () => {
    expect(APP_NAME).toBe('Aegis');
    expect(CRYPTO_FORMAT_VERSION).toBe(1);
  });
});
