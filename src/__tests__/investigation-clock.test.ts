import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { LeaseTable, monotonicClock, monotonicNow } from '../investigation/lease.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

describe('lease clock is monotonic', () => {
  it('a backward clock step does not revive an expired lease', () => {
    let now = 1_000;
    const table = new LeaseTable({ ttlMs: 1_000, clock: () => now });
    table.acquire('intent-1', 'worker-a');
    now = 3_000;
    expect(table.get('intent-1')).toBeUndefined();
    now = 1_500; // clock steps back
    expect(table.get('intent-1')).toBeUndefined();
    expect(() => table.heartbeat('intent-1', 'worker-a')).toThrow();
  });

  it('a backward step never moves lease times backwards', () => {
    let now = 10_000;
    const table = new LeaseTable({ ttlMs: 1_000, clock: () => now });
    table.acquire('k', 'a');
    now = 10_900;
    expect(table.get('k')).toBeDefined();
    now = 5_000; // step back before heartbeating
    const lease = table.heartbeat('k', 'a');
    expect(lease.expiresAt).toBe(11_900);
  });

  it('a non-finite clock refuses before any change', () => {
    let now = 1_000;
    const table = new LeaseTable({ ttlMs: 1_000, clock: () => now });
    now = Number.NaN;
    expect(() => table.acquire('k', 'a')).toThrow();
    now = 1_100;
    expect(table.get('k')).toBeUndefined();
    expect(table.acquire('k', 'b').holder).toBe('b');
    now = Number.POSITIVE_INFINITY;
    expect(() => table.heartbeat('k', 'b')).toThrow();
    now = 1_200;
    expect(table.get('k')?.holder).toBe('b');
  });

  it('the default clock is monotonic and close to wall time', () => {
    const clock = monotonicClock();
    const a = clock();
    const b = clock();
    expect(b).toBeGreaterThanOrEqual(a);
    expect(Math.abs(monotonicNow() - Date.now())).toBeLessThan(60_000);
  });
});

describe('board clock', () => {
  it('a backward step does not keep a claim alive on the board', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const b = auth.worker('worker-b');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), claimTtlMs: 1_000, clock: () => now });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    now += 2_000;
    expect((await board.read(op)).intents[0].status).toBe('open');
    now -= 1_500;
    expect((await board.read(op)).intents[0].status).toBe('open');
    expect((await board.claimIntent({ intentId: intent.id, by: b })).ok).toBe(true);
  });

  it('a NaN clock is refused with bad_input and leaves no state behind', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate(), clock: () => now });
    const good = now;
    now = Number.NaN;
    await expect(board.acquireReason(a)).rejects.toMatchObject({ code: 'bad_input' });
    now = good + 1;
    expect((await board.read(op)).reason).toBeUndefined();
    expect(board.events()).toHaveLength(0);
  });

  it('the board defaults to the monotonic clock', async () => {
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() });
    const before = Date.now();
    await board.addHint({ by: op, text: 'h' });
    const at = Date.parse(board.events()[0].at);
    expect(Math.abs(at - before)).toBeLessThan(60_000);
  });
});
