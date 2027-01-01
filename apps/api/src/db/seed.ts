import crypto from 'node:crypto';
import { DEFAULT_ARGON2ID_PARAMS, type EncryptedVaultEnvelopeV1 } from '@aegis/shared';
import { createDatabase } from './connection.js';
import { UserRepository } from './repositories.js';
import { hashAuthKey } from '../security/auth-hash.js';

/**
 * Educational seed script: inserts a synthetic demo user with placeholder
 * encrypted vault metadata. No real credentials or secrets are stored.
 */
async function seed(): Promise<void> {
  const db = await createDatabase();
  const users = new UserRepository(db);

  const demoEmail = 'demo@aegis.local';
  const existing = users.findByEmail(demoEmail);
  if (existing) {
    console.log(`Seed skipped: ${demoEmail} already exists.`);
    db.close();
    return;
  }

  // Fake demo authKey (never use in production; educational seed only)
  const fakeDemoAuthKey = crypto.randomBytes(32).toString('base64url');
  const authKeyHash = await hashAuthKey(fakeDemoAuthKey);
  const fakeClientSalt = crypto.randomBytes(16).toString('base64url');

  const placeholderEnvelope: EncryptedVaultEnvelopeV1 = {
    version: 1,
    alg: 'AES-256-GCM',
    iv: crypto.randomBytes(12).toString('base64url'),
    aad: Buffer.from('aegis:vault:v1', 'utf8').toString('base64url'),
    ciphertext: Buffer.from('placeholder-encrypted-demo-blob', 'utf8').toString('base64url'),
  };

  users.createUserWithVault({
    email: demoEmail,
    kdfAlg: 'argon2id',
    kdfSalt: fakeClientSalt,
    kdfParams: { ...DEFAULT_ARGON2ID_PARAMS },
    authKeyHash,
    initialEnvelopeJson: JSON.stringify(placeholderEnvelope),
  });

  console.log(`Seeded educational demo account: ${demoEmail}`);
  db.close();
}

seed().catch((error) => {
  console.error('Seed failed:', error);
  process.exit(1);
});
