/**
 * Child process for the cross-process journal lock test. Spins until the
 * start time, tries one append, prints the outcome as JSON, then stays alive
 * briefly so a winner is still a live lock holder while the others finish.
 */
import { JsonlBoardStore } from '../../investigation/store.js';
import type { BoardEvent } from '../../investigation/events.js';

const [file, id, startAt] = process.argv.slice(2) as [string, string, string];
const event = { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'reason_acquired', by: { kind: 'worker', id } } as BoardEvent;

while (Date.now() < Number(startAt)) {
  /* spin: all children start together */
}
const store = new JsonlBoardStore(file, { key: Buffer.alloc(32, 7) });
try {
  await store.append([event]);
  console.log(JSON.stringify({ ok: true }));
} catch (err) {
  console.log(JSON.stringify({ ok: false, message: (err as Error).message }));
}
await new Promise((resolve) => setTimeout(resolve, 1500));
process.exit(0);
