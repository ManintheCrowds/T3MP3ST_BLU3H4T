import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

describe('events are validated before they are applied', () => {
  it('rejects an oversized creator id before anything is stored', () => {
    const auth = new BoardAuthority();
    expect(() => auth.human('x'.repeat(70_000))).toThrow();
  });

  it('refuses an invalid clock without leaking a lease', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const w = auth.worker('worker-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), clock: () => now });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(w);
    const intent = await board.proposeIntent({ by: w, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await board.releaseReason(w);
    const good = now;
    now = Number.NaN;
    await expect(board.acquireReason(w)).rejects.toBeInstanceOf(Error);
    now = good;
    expect((await board.acquireReason(auth.worker('worker-b'))).holder).toBe('worker-b');
    expect((await board.read(op)).intents[0].id).toBe(intent.id);
  });
});
