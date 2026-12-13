import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const options = (missionId = 'mission-1'): BoardOptions => ({ missionId, scope: [], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-openfail-'));
  dirs.push(dir);
  return path.join(dir, 'j.jsonl');
}
function store(file: string, opts: { maxEvents?: number } = {}): JsonlBoardStore {
  const s = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY, ...opts });
  stores.push(s);
  return s;
}
afterEach(async () => {
  for (const s of stores.splice(0)) await s.close();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe('a failed open() releases the journal lock', () => {
  it('after a wrong-mission replay failure, a second open on the same journal works', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), store(file));
    await first.addHint({ by: op, text: 'kept' });
    await first.close();

    await expect(InvestigationBoard.open(options('other-mission'), store(file))).rejects.toMatchObject({ code: 'replay_failed' });
    expect(existsSync(`${file}.lock`)).toBe(false);

    const again = await InvestigationBoard.open(options(), store(file));
    expect(again.events()).toHaveLength(1);
  });

  it('after a load failure (journal over its limit), the lock is released too', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), store(file));
    for (const text of ['a', 'b', 'c']) await first.addHint({ by: op, text });
    await first.close();

    await expect(InvestigationBoard.open(options(), store(file, { maxEvents: 2 }))).rejects.toThrow(/limit/);
    expect(existsSync(`${file}.lock`)).toBe(false);
    await expect(InvestigationBoard.open(options(), store(file))).resolves.toBeDefined();
  });

  it('a failed open does not remove a lock another writer holds', async () => {
    const file = journalPath();
    const holder = await InvestigationBoard.open(options(), store(file));
    await holder.addHint({ by: op, text: 'held' });
    await expect(InvestigationBoard.open(options(), store(file))).rejects.toThrow(/locked/);
    expect(existsSync(`${file}.lock`)).toBe(true);
    await holder.addHint({ by: op, text: 'holder still works' });
  });

  it('a corrupt journal fails to open and leaves no lock behind', async () => {
    const file = journalPath();
    writeFileSync(file, 'this is not json\n');
    await expect(InvestigationBoard.open(options(), store(file))).rejects.toThrow(/not JSON/);
    expect(existsSync(`${file}.lock`)).toBe(false);
  });
});
