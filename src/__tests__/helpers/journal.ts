import { afterEach } from 'vitest';
import { JsonlBoardStore } from '../../investigation/store.js';

const open: JsonlBoardStore[] = [];

/**
 * A fresh JSONL store for `file`, as after a process restart: every store
 * opened earlier through this helper is closed first, releasing its
 * single-writer lock.
 */
export async function restartStore(file: string): Promise<JsonlBoardStore> {
  await closeStores();
  const store = new JsonlBoardStore(file);
  open.push(store);
  return store;
}

export async function closeStores(): Promise<void> {
  for (const store of open.splice(0)) await store.close();
}

afterEach(closeStores);
