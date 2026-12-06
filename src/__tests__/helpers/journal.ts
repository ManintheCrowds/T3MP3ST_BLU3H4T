import { afterEach } from 'vitest';
import { JsonlBoardStore } from '../../investigation/store.js';

const open: JsonlBoardStore[] = [];

/** A fixed, obviously fake MAC key for tests (32 bytes of 0x07). Never a real secret. */
export const TEST_JOURNAL_KEY = Buffer.alloc(32, 7);

/**
 * A fresh JSONL store for `file`, as after a process restart: every store
 * opened earlier through this helper is closed first, releasing its
 * single-writer lock.
 */
export async function restartStore(file: string): Promise<JsonlBoardStore> {
  await closeStores();
  const store = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY });
  open.push(store);
  return store;
}

export async function closeStores(): Promise<void> {
  for (const store of open.splice(0)) await store.close();
}

afterEach(closeStores);
