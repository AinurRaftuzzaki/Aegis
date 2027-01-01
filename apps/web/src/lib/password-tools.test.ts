import { describe, expect, it } from 'vitest';
import { generatePassphrase, generateRandomPassword, secureRandomInt } from './password-generator';
import { evaluatePasswordStrength } from './password-strength';

describe('Password generator and strength estimator', () => {
  it('generates unbiased random integers within [0, max)', () => {
    for (let i = 0; i < 50; i++) {
      const value = secureRandomInt(10);
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(10);
    }
    expect(() => secureRandomInt(0)).toThrow();
  });

  it('generates random passwords honoring length, character sets, and ambiguous exclusion', () => {
    const pw = generateRandomPassword({
      length: 24,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });

    expect(pw).toHaveLength(24);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[^a-zA-Z0-9]/.test(pw)).toBe(true);
    expect(/[0Oo1lI]/.test(pw)).toBe(false);

    expect(() =>
      generateRandomPassword({
        length: 16,
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        excludeAmbiguous: false,
      }),
    ).toThrow();
  });

  it('generates passphrases with requested word count and separator', () => {
    const phrase = generatePassphrase({
      wordCount: 5,
      separator: '-',
      capitalize: true,
      includeNumber: true,
    });

    const parts = phrase.split('-');
    expect(parts).toHaveLength(5);
    expect(parts.some((w) => /\d{2}$/.test(w))).toBe(true);
  });

  it('evaluates password strength accurately and penalizes weak patterns', () => {
    expect(evaluatePasswordStrength('').score).toBe(0);
    expect(evaluatePasswordStrength('abc').score).toBe(0);

    const repeated = evaluatePasswordStrength('aaaaaaaaaaaa');
    expect(repeated.score).toBeLessThanOrEqual(1);
    expect(repeated.feedback.some((f) => f.includes('pengulangan'))).toBe(true);

    const sequential = evaluatePasswordStrength('abcd1234efgh');
    expect(sequential.feedback.some((f) => f.includes('urutan'))).toBe(true);

    const strong = generateRandomPassword({
      length: 20,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: false,
    });
    expect(evaluatePasswordStrength(strong).score).toBe(4);
  });
});
