import type { VaultEntry } from '@aegis/shared';

export interface DuplicateAuditResult {
  /** Maps entry.id -> total number of entries sharing that same password (only when >= 2) */
  duplicateCountByEntryId: Record<string, number>;
  /** Number of distinct passwords used more than once */
  duplicateGroupCount: number;
  /** Total entries that share a password with at least one other entry */
  affectedEntryCount: number;
}

export function findDuplicatePasswords(entries: VaultEntry[]): DuplicateAuditResult {
  const byPassword = new Map<string, string[]>();

  for (const entry of entries) {
    if (!entry.password) continue;
    const list = byPassword.get(entry.password);
    if (list) {
      list.push(entry.id);
    } else {
      byPassword.set(entry.password, [entry.id]);
    }
  }

  const duplicateCountByEntryId: Record<string, number> = {};
  let duplicateGroupCount = 0;
  let affectedEntryCount = 0;

  for (const ids of byPassword.values()) {
    if (ids.length >= 2) {
      duplicateGroupCount += 1;
      affectedEntryCount += ids.length;
      for (const id of ids) {
        duplicateCountByEntryId[id] = ids.length;
      }
    }
  }

  return {
    duplicateCountByEntryId,
    duplicateGroupCount,
    affectedEntryCount,
  };
}
