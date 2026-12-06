import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const options = () => ({ missionId: 'mission-1', scope: [] as string[], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-lock-'));
  dirs.push(dir);
  return path.join(dir, 'j.jsonl');
}
function store(file: string): JsonlBoardStore {
  const s = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY });
  stores.push(s);
  return s;
}
afterEach(async () => {
  for (const s of stores.splice(0)) await s.close();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

/** The pid of a process that has already exited. */
function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', '0']);
  return child.pid as number;
}

describe('single-writer journal lock', () => {
  it('a second writer on the same journal is refused while the first is open', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), store(file));
    await first.addHint({ by: op, text: 'a' });
    await expect(InvestigationBoard.open(options(), store(file))).rejects.toThrow(/locked/);
    expect(readFileSync(`${file}.lock`, 'utf8')).toMatch(new RegExp(`^${process.pid} [0-9a-f]{32}\\n$`));
    expect(statSync(`${file}.lock`).mode & 0o777).toBe(0o600);
  });

  it('closing the board releases the lock for the next writer', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), store(file));
    await first.addHint({ by: op, text: 'a' });
    await first.close();
    expect(existsSync(`${file}.lock`)).toBe(false);
    await expect(first.addHint({ by: op, text: 'after close' })).rejects.toMatchObject({ code: 'store_failed' });
    const second = await InvestigationBoard.open(options(), store(file));
    await second.addHint({ by: op, text: 'b' });
    expect(second.events().map((e) => e.seq)).toEqual([1, 2]);
  });

  it('takes over a lock left by a process that no longer exists', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, `${deadPid()}\n`);
    const board = await InvestigationBoard.open(options(), store(file));
    await board.addHint({ by: op, text: 'a' });
    expect(readFileSync(`${file}.lock`, 'utf8')).toMatch(new RegExp(`^${process.pid} [0-9a-f]{32}\\n$`));
  });

  it('refuses a lock held by a live process', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, `${process.ppid}\n`);
    await expect(store(file).load()).rejects.toThrow(/locked/);
    expect(readFileSync(`${file}.lock`, 'utf8')).toBe(`${process.ppid}\n`);
  });

  it('refuses, and does not remove, an unreadable lock file', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, 'not a pid');
    await expect(store(file).load()).rejects.toThrow(/locked/);
    expect(readFileSync(`${file}.lock`, 'utf8')).toBe('not a pid');
  });

  it('a closed store cannot be reused', async () => {
    const file = journalPath();
    const s = store(file);
    await s.load();
    await s.close();
    await expect(s.load()).rejects.toThrow(/closed/);
  });
});
