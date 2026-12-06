import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BoardEvent } from '../investigation/events.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const s of stores.splice(0)) await s.close();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

function journal(): { file: string; store: JsonlBoardStore } {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-owner-'));
  dirs.push(dir);
  const file = path.join(dir, 'j.jsonl');
  const store = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY });
  stores.push(store);
  return { file, store };
}

const event = { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'reason_acquired', by: { kind: 'worker', id: 'w1' } } as BoardEvent;

/**
 * A test cannot chown a file to another user without privileges, so the
 * process's own uid is faked instead: the file is then "owned by someone
 * else" from the store's point of view.
 */
const actAsAnotherUser = () => vi.spyOn(process, 'getuid').mockReturnValue((process.getuid?.() ?? 0) + 1);

describe.skipIf(typeof process.getuid !== 'function')('journal file ownership', () => {
  it('refuses to load a journal owned by another user', async () => {
    const { file, store } = journal();
    writeFileSync(file, '', { mode: 0o600 });
    actAsAnotherUser();
    await expect(store.load()).rejects.toThrow(/owned by another user/);
  });

  it('refuses to append to a journal owned by another user, and writes nothing', async () => {
    const { file, store } = journal();
    writeFileSync(file, '', { mode: 0o600 });
    actAsAnotherUser();
    await expect(store.append([event])).rejects.toThrow(/owned by another user/);
    expect(statSync(file).size).toBe(0);
  });

  it('does not loosen or tighten the permissions of a file it refuses', async () => {
    const { file, store } = journal();
    writeFileSync(file, '', { mode: 0o644 });
    chmodSync(file, 0o644);
    actAsAnotherUser();
    await expect(store.load()).rejects.toThrow(/owned by another user/);
    expect(statSync(file).mode & 0o777).toBe(0o644);
  });

  it('accepts a journal owned by the current user', async () => {
    const { file, store } = journal();
    writeFileSync(file, '', { mode: 0o600 });
    await expect(store.load()).resolves.toEqual([]);
  });
});
