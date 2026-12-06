import { describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard } from '../investigation/board.js';
import { LeaseError, MAX_CLOCK_JUMP_MS, MAX_CLOCK_MS, monotonicClock } from '../investigation/lease.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

const T0 = Date.parse('2026-12-06T12:00:00.000Z');

describe('monotonicClock rejects readings it cannot trust (Auditor r2 NIT-3)', () => {
  it('refuses readings outside the Date range', () => {
    for (const bad of [MAX_CLOCK_MS + 1, -MAX_CLOCK_MS - 1, 1e16, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => monotonicClock(() => bad)(), String(bad)).toThrow(LeaseError);
    }
    expect(monotonicClock(() => MAX_CLOCK_MS)()).toBe(MAX_CLOCK_MS);
  });

  it('refuses a forward spike without remembering it', () => {
    let now = T0;
    const clock = monotonicClock(() => now);
    expect(clock()).toBe(T0);
    now = T0 + 1e15; // far beyond a year
    expect(() => clock()).toThrow(/ahead/);
    now = T0 + 1_000; // normal time resumes, not stuck at the spike
    expect(clock()).toBe(T0 + 1_000);
  });

  it('accepts a jump of exactly the limit and refuses one ms more', () => {
    let now = T0;
    const clock = monotonicClock(() => now);
    clock();
    now = T0 + MAX_CLOCK_JUMP_MS;
    expect(clock()).toBe(T0 + MAX_CLOCK_JUMP_MS);
    now += MAX_CLOCK_JUMP_MS + 1;
    expect(() => clock()).toThrow(LeaseError);
  });
});

describe('the board turns a bad clock into a coded error and keeps working', () => {
  it('an out-of-range reading is bad_input, not a RangeError, and the board recovers', async () => {
    let now = T0;
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate(), clock: () => now });
    await board.addHint({ by: op, text: 'before' });
    now = 1e16;
    const err = await board.addHint({ by: op, text: 'during' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BoardError);
    expect((err as BoardError).code).toBe('bad_input');
    now = T0 + 10;
    await board.addHint({ by: op, text: 'after' });
    expect(board.events().map((e) => e.seq)).toEqual([1, 2]);
  });

  it('a spike does not push a claim lease out for good', async () => {
    let now = T0;
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const reasoner = auth.worker('reasoner');
    const worker = auth.worker('worker-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), claimTtlMs: 1_000, clock: () => now });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(reasoner);
    const intent = await board.proposeIntent({ by: reasoner, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await board.claimIntent({ intentId: intent.id, by: worker });
    now = T0 + 1e15;
    await expect(board.heartbeatIntent(intent.id, worker)).rejects.toMatchObject({ code: 'bad_input' });
    now = T0 + 2_000; // an ordinary two seconds later, past the one-second ttl
    const view = await board.read(op);
    expect(view.intents[0]?.status).toBe('open');
  });
});
