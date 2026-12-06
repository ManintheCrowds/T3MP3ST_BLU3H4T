import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { BoardStoreError, JsonlBoardStore, generateJournalKey } from '../investigation/store.js';

describe('journal key helper (Auditor r2 NIT-5)', () => {
  it('makes a fresh 32-byte random key each time', () => {
    const a = generateJournalKey();
    const b = generateJournalKey();
    expect(a).toHaveLength(32);
    expect(b).toHaveLength(32);
    expect(a.equals(b)).toBe(false);
    expect(new Set(a).size).toBeGreaterThan(8);
  });

  it('a generated key is accepted by the store and a short key is still refused', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'board-key-'));
    try {
      expect(() => new JsonlBoardStore(path.join(dir, 'j.jsonl'), { key: generateJournalKey() })).not.toThrow();
      expect(() => new JsonlBoardStore(path.join(dir, 'k.jsonl'), { key: Buffer.alloc(31, 1) })).toThrow(BoardStoreError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
