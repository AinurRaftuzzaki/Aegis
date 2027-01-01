import { describe, expect, it } from 'vitest';
import { APP_NAME, CRYPTO_FORMAT_VERSION } from '@aegis/shared';

describe('@aegis/web shared integration', () => {
  it('uses shared Aegis constants', () => {
    expect(APP_NAME).toBe('Aegis');
    expect(CRYPTO_FORMAT_VERSION).toBe(1);
  });
});
