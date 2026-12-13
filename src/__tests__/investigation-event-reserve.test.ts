import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import { effectiveReserve, resolveLimits } from '../investigation/limits.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const looper = auth.worker('looper');

function options(extra: Partial<BoardOptions> = {}): BoardOptions {
  return {
    missionId: 'mission-1',
    scope: ['app.example.invalid'],
    authority: auth,
    contentGate: allowAllGate(),
    claimTtlMs: 600_000,
    reasonTtlMs: 600_000,
    ...extra,
  };
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

async function seeded(board: InvestigationBoard) {
  const goal = await board.addGoal({ by: op, text: 'find the cause of the spike' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(reasoner);
  return intent;
}

/** Loops release/claim as fast as the board allows until it is refused. Returns the refusal code. */
async function hammer(board: InvestigationBoard, intentId: string): Promise<string | undefined> {
  await board.claimIntent({ intentId, by: looper });
  for (let i = 0; i < 1000; i++) {
    const released = await codeOf(board.releaseIntent(intentId, looper));
    if (released) return released;
    try {
      const claimed = await board.claimIntent({ intentId, by: looper });
      if (!claimed.ok) return `refused: ${claimed.reason}`;
    } catch (err) {
      return err instanceof BoardError ? err.code : String(err);
    }
  }
  return undefined;
}

const dirs: string[] = [];
const stores: JsonlBoardStore[] = [];
afterEach(async () => {
  for (const s of stores.splice(0)) await s.close();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe('a looping worker cannot use up the journal budget humans need', () => {
  it('in memory: workers stop at the reserve, humans still write, nothing latches', async () => {
    const board = new InvestigationBoard(options({ limits: { maxEvents: 60, humanEventReserve: 12, writesPerWindow: 100_000 } }));
    const intent = await seeded(board);
    expect(await hammer(board, intent.id)).toBe('limit_reached');
    const used = board.events().length;
    expect(used).toBeLessThanOrEqual(60 - 12);
    // Humans keep the reserve: hints, a goal and a reason lock change all land.
    for (let i = 0; i < 5; i++) await board.addHint({ by: op, text: `steer ${i}` });
    await board.addGoal({ by: op, text: 'a new goal' });
    expect(board.events().length).toBe(used + 6);
    expect(await board.read(op)).toBeDefined();
  });

  it('in memory: even humans stop at the hard cap, with limit_reached and no latch', async () => {
    const board = new InvestigationBoard(options({ limits: { maxEvents: 10, humanEventReserve: 2, writesPerWindow: 100_000 } }));
    for (let i = 0; i < 10; i++) await board.addHint({ by: op, text: `h${i}` });
    expect(await codeOf(board.addHint({ by: op, text: 'over' }))).toBe('limit_reached');
    expect(board.events()).toHaveLength(10);
    expect(await board.read(op)).toBeDefined();
  });

  it('on disk: the board stops before the store cap, so the journal never latches and reopens clean', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'board-reserve-'));
    dirs.push(dir);
    const file = path.join(dir, 'j.jsonl');
    const open = async () => {
      for (const s of stores.splice(0)) await s.close();
      const store = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY, maxEvents: 60 });
      stores.push(store);
      return InvestigationBoard.open(options({ limits: { writesPerWindow: 100_000 } }), store);
    };
    const board = await open();
    const intent = await seeded(board);
    expect(await hammer(board, intent.id)).toBe('limit_reached');
    // The default reserve is 1000, but never more than half of the 60-event cap.
    await board.addHint({ by: op, text: 'the operator can still write' });
    await board.addHint({ by: op, text: 'and again' });
    const count = board.events().length;
    const reopened = await open();
    expect(reopened.events()).toHaveLength(count);
    expect(reopened.quarantined()).toEqual([]);
    await reopened.addHint({ by: op, text: 'after a restart' });
  });

  it('expiry housekeeping may use the reserve', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const board = new InvestigationBoard(options({ clock: () => now, claimTtlMs: 1_000, limits: { maxEvents: 20, humanEventReserve: 10, writesPerWindow: 100_000 } }));
    const intent = await seeded(board); // 4 events: goal, reason lock in, proposal, reason lock out
    await board.claimIntent({ intentId: intent.id, by: looper }); // 5
    for (let i = 0; i < 2; i++) {
      await board.releaseIntent(intent.id, looper);
      await board.claimIntent({ intentId: intent.id, by: looper });
    } // 9
    await board.acquireReason(auth.worker('filler')); // 10: the worker budget (20 - 10 reserve) is now spent
    expect(await codeOf(board.releaseIntent(intent.id, looper))).toBe('limit_reached');
    now += 2_000; // the lease goes stale; reaping journals intent_expired from the reserve
    expect(await board.reap()).toEqual([intent.id]);
    expect(board.events().map((e) => e.type)).toContain('intent_expired');
  });
});

describe('human headroom in the node and text caps (TW N-6)', () => {
  it('workers stop short of maxNodes, humans can use the reserve', async () => {
    const board = new InvestigationBoard(options({ limits: { maxNodes: 20, humanNodeReserve: 5, writesPerWindow: 100_000 } }));
    const intent = await seeded(board); // goal + intent = 2 nodes
    await board.claimIntent({ intentId: intent.id, by: looper });
    let facts = 0;
    for (; facts < 40; facts++) {
      const code = await codeOf(board.recordFact({ intentId: intent.id, by: looper, text: `f${facts}` }));
      if (code) {
        expect(code).toBe('limit_reached');
        break;
      }
    }
    expect(facts).toBe(20 - 5 - 2);
    for (let i = 0; i < 5; i++) await board.addHint({ by: op, text: `hint ${i}` });
    expect(await codeOf(board.addHint({ by: op, text: 'one too many' }))).toBe('limit_reached');
  });

  it('workers stop short of maxTextBytes, humans can use the last tenth', async () => {
    const board = new InvestigationBoard(options({ limits: { maxTextBytes: 100, writesPerWindow: 100_000 } }));
    const goal = await board.addGoal({ by: op, text: 'g' }); // 1 byte
    await board.acquireReason(reasoner);
    const intent = await board.proposeIntent({ by: reasoner, text: 'x'.repeat(80), target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await board.releaseReason(reasoner);
    await board.claimIntent({ intentId: intent.id, by: looper });
    // 81 used; a worker may use up to 90.
    expect(await codeOf(board.recordFact({ intentId: intent.id, by: looper, text: 'y'.repeat(10) }))).toBe('limit_reached');
    await board.recordFact({ intentId: intent.id, by: looper, text: 'y'.repeat(9) });
    await board.addHint({ by: op, text: 'z'.repeat(10) });
  });
});

describe('reserve configuration', () => {
  it('accepts zero reserves and rejects malformed ones', () => {
    expect(resolveLimits({ humanEventReserve: 0, humanNodeReserve: 0 }).humanEventReserve).toBe(0);
    expect(() => resolveLimits({ humanEventReserve: -1 })).toThrow();
    expect(() => resolveLimits({ maxEvents: 0 })).toThrow();
    expect(() => resolveLimits({ humanNodeReserve: 1.5 })).toThrow();
  });

  it('never reserves more than half of the cap', () => {
    expect(effectiveReserve(1000, 60)).toBe(30);
    expect(effectiveReserve(5, 60)).toBe(5);
    expect(effectiveReserve(1000, 1)).toBe(0);
  });
});
