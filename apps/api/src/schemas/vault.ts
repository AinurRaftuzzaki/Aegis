import { z } from 'zod';
import { encryptedEnvelopeSchema } from './auth.js';

export const updateVaultSchema = z.object({
  expectedVersion: z.number().int().min(1),
  envelope: encryptedEnvelopeSchema,
});
