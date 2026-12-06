import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore, type JsonlBoardStoreOptions } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const options = () => ({ missionId: 'mission-1', scope: [] as string[], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-caps-'));
  dirs.push(dir);
  return path.join(dir, 'j.jsonl');
}
async function store(file: string, opts?: JsonlBoardStoreOptions): Promise<JsonlBoardStore> {
  for (const s of stores.splice(0)) await s.close();
  const s = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY, ...opts });
  stores.push(s);
  return s;
}
afterEach(async () => {
  for (const s of stores.splice(0)) await s.close();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe('journal size and event caps', () => {
  it('refuses an append past maxEvents and keeps the journal intact', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), await store(file, { maxEvents: 2 }));
    await board.addHint({ by: op, text: 'a' });
    await board.addHint({ by: op, text: 'b' });
    // The board knows the store's cap and refuses first, without latching.
    await expect(board.addHint({ by: op, text: 'c' })).rejects.toMatchObject({ code: 'limit_reached' });
    await expect(board.addHint({ by: op, text: 'd' })).rejects.toMatchObject({ code: 'limit_reached' });
    expect(await board.read(op)).toBeDefined();
    const reopened = await InvestigationBoard.open(options(), await store(file, { maxEvents: 2 }));
    expect(reopened.events()).toHaveLength(2);
  });

  it('the store itself still refuses an append past maxEvents', async () => {
    const file = journalPath();
    const raw = await store(file, { maxEvents: 1 });
    const event = (seq: number) => ({ v: 1, seq, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'reason_acquired', by: { kind: 'worker', id: 'w1' } }) as never;
    await raw.append([event(1)]);
    await expect(raw.append([event(2)])).rejects.toThrow(/event limit/);
  });

  it('refuses to load a journal holding more events than maxEvents', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), await store(file));
    for (const text of ['a', 'b', 'c']) await board.addHint({ by: op, text });
    await expect((await store(file, { maxEvents: 2 })).load()).rejects.toThrow(/limit/);
  });

  it('refuses an append past maxBytes', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), await store(file, { maxBytes: 400 }));
    await board.addHint({ by: op, text: 'small' });
    await expect(board.addHint({ by: op, text: 'x'.repeat(400) })).rejects.toMatchObject({ code: 'store_failed' });
  });

  it('refuses to load a file larger than maxBytes without parsing it', async () => {
    const file = journalPath();
    writeFileSync(file, `${'not json '.repeat(200)}\n`);
    await expect((await store(file, { maxBytes: 100 })).load()).rejects.toThrow(/size limit/);
  });

  it('rejects malformed limits', () => {
    expect(() => new JsonlBoardStore('j.jsonl', { key: TEST_JOURNAL_KEY, maxBytes: 0 })).toThrow();
    expect(() => new JsonlBoardStore('j.jsonl', { key: TEST_JOURNAL_KEY, maxEvents: 1.5 })).toThrow();
  });
});
