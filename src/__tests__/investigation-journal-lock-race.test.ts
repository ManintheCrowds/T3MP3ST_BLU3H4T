import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { BoardEvent } from '../investigation/events.js';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-lockrace-'));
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
  return spawnSync(process.execPath, ['-e', '0']).pid as number;
}

const reasonEvent = (seq: number, id: string): BoardEvent => ({ v: 1, seq, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'reason_acquired', by: { kind: 'worker', id } }) as BoardEvent;

describe('stale lock takeover is atomic', () => {
  it('lets exactly one of many simultaneous starters take a stale lock, over many trials', async () => {
    const STARTERS = 8;
    const TRIALS = 150;
    let winnersSeen = 0;
    for (let trial = 0; trial < TRIALS; trial++) {
      const file = journalPath();
      writeFileSync(`${file}.lock`, `${deadPid()}\n`);
      const contenders = Array.from({ length: STARTERS }, (_, n) => ({ n, s: store(file) }));
      const results = await Promise.allSettled(contenders.map(({ n, s }) => s.append([reasonEvent(1, `starter-${n}`)])));
      const winners = results.flatMap((r, i) => (r.status === 'fulfilled' ? [i] : []));
      expect(winners, `trial ${trial}`).toHaveLength(1);
      for (const r of results) if (r.status === 'rejected') expect(String(r.reason)).toMatch(/locked|lost/);
      winnersSeen += winners.length;
      // The journal holds one event and opens, in order.
      const winner = (contenders[winners[0] as number] as (typeof contenders)[number]).s;
      await winner.close();
      const reopened = await InvestigationBoard.open(
        { missionId: 'mission-1', scope: [], authority: new BoardAuthority(), contentGate: allowAllGate() },
        store(file),
      );
      expect(reopened.events().map((e) => e.seq)).toEqual([1]);
      expect(readdirSync(path.dirname(file)).filter((name) => name !== 'j.jsonl' && name !== 'j.jsonl.head' && !name.startsWith('j.jsonl.lock'))).toEqual([]);
      for (const { s } of contenders) await s.close();
      stores.length = 0;
    }
    expect(winnersSeen).toBe(TRIALS);
  }, 120_000);

  it('leaves no lock, guard or temp files behind after a takeover', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, `${deadPid()}\n`);
    const s = store(file);
    await s.append([reasonEvent(1, 'solo')]);
    expect(readdirSync(path.dirname(file)).sort()).toEqual(['j.jsonl', 'j.jsonl.head', 'j.jsonl.lock']);
    await s.close();
    expect(readdirSync(path.dirname(file)).sort()).toEqual(['j.jsonl', 'j.jsonl.head']);
  });

  it('clears a takeover guard left by a process that died, then proceeds', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, `${deadPid()}\n`);
    writeFileSync(`${file}.lock.takeover`, `${deadPid()} ${'a'.repeat(32)}\n`);
    await store(file).append([reasonEvent(1, 'solo')]);
    expect(existsSync(`${file}.lock.takeover`)).toBe(false);
  });

  it('refuses while a live process holds the takeover guard', async () => {
    const file = journalPath();
    writeFileSync(`${file}.lock`, `${deadPid()}\n`);
    writeFileSync(`${file}.lock.takeover`, `${process.ppid} ${'b'.repeat(32)}\n`);
    await expect(store(file).append([reasonEvent(1, 'solo')])).rejects.toThrow(/locked/);
    expect(readFileSync(`${file}.lock.takeover`, 'utf8')).toContain(String(process.ppid));
  });
});

describe('the lock carries a nonce that is checked', () => {
  it('a store whose lock was replaced fails closed on append and never removes the new holder\'s lock', async () => {
    const file = journalPath();
    const a = store(file);
    await a.append([reasonEvent(1, 'first')]);
    const other = `${process.pid} ${'c'.repeat(32)}\n`;
    writeFileSync(`${file}.lock`, other); // someone else now holds the lock
    await expect(a.append([reasonEvent(2, 'second')])).rejects.toThrow(/lost/);
    await a.close();
    expect(readFileSync(`${file}.lock`, 'utf8')).toBe(other);
    // Nothing was appended after the lock was lost.
    expect(readFileSync(file, 'utf8').trim().split('\n')).toHaveLength(1);
  });

  it('a store whose lock file vanished fails closed instead of writing', async () => {
    const file = journalPath();
    const a = store(file);
    await a.append([reasonEvent(1, 'first')]);
    rmSync(`${file}.lock`);
    await expect(a.append([reasonEvent(2, 'second')])).rejects.toThrow(/lost/);
  });

  it('close() does not remove a lock it no longer owns', async () => {
    const file = journalPath();
    const a = store(file);
    await a.load();
    const other = `${deadPid()} ${'d'.repeat(32)}\n`;
    writeFileSync(`${file}.lock`, other);
    await a.close();
    expect(readFileSync(`${file}.lock`, 'utf8')).toBe(other);
  });
});

describe('stale lock takeover across real processes', () => {
  it('lets exactly one of several processes take a stale lock, and the journal opens in order', async () => {
    const { spawn } = await import('node:child_process');
    const child = path.join(__dirname, 'helpers', 'lock-child.ts');
    const root = process.cwd();
    for (let trial = 0; trial < 3; trial++) {
      const file = journalPath();
      writeFileSync(`${file}.lock`, `${deadPid()}\n`);
      const startAt = Date.now() + 3_000;
      const runs = Array.from({ length: 6 }, (_, n) =>
        new Promise<{ ok: boolean; message?: string }>((resolve, reject) => {
          const proc = spawn(process.execPath, ['--import', 'tsx', child, file, `proc-${n}`, String(startAt)], { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] });
          let out = '';
          proc.stdout.on('data', (chunk: Buffer) => (out += chunk.toString()));
          proc.on('error', reject);
          proc.on('close', () => {
            try {
              resolve(JSON.parse(out.trim().split('\n')[0] ?? ''));
            } catch {
              reject(new Error(`child printed no result: ${out}`));
            }
          });
        }),
      );
      const results = await Promise.all(runs);
      expect(results.filter((r) => r.ok), `trial ${trial}: ${JSON.stringify(results)}`).toHaveLength(1);
      const reopened = await InvestigationBoard.open(
        { missionId: 'mission-1', scope: [], authority: new BoardAuthority(), contentGate: allowAllGate() },
        (() => {
          rmSync(`${file}.lock`, { force: true }); // the winner process has exited; its lock is stale
          return store(file);
        })(),
      );
      expect(reopened.events().map((e) => e.seq)).toEqual([1]);
    }
  }, 120_000);
});
