import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardEvent } from '../investigation/events.js';
import { BoardAuthority } from '../investigation/principals.js';
import { MemoryBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';

class CountingStore extends MemoryBoardStore {
  appends = 0;
  override async append(events: readonly BoardEvent[]): Promise<void> {
    this.appends++;
    await super.append(events);
  }
}

describe('read() has no side effects', () => {
  it('shows a stale claim and reason lock as free without reaping or journaling', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const store = new CountingStore();
    const board = await InvestigationBoard.open(
      { missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), claimTtlMs: 1_000, reasonTtlMs: 1_000, clock: () => now },
      store,
    );
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    now += 5_000;

    const eventsBefore = board.events().length;
    const appendsBefore = store.appends;
    const view = await board.read(op);
    await board.read(op);
    await board.export(op, 'json');

    expect(view.intents[0]).toEqual({ id: intent.id, target: 'app.example.invalid', tool: 'dns_lookup', status: 'open' });
    expect(view.reason).toBeUndefined();
    expect(board.events()).toHaveLength(eventsBefore);
    expect(store.appends).toBe(appendsBefore);
    expect(board.events().some((e) => e.type === 'intent_expired' || e.type === 'reason_expired')).toBe(false);

    // A write still reaps and journals as before.
    await board.reap();
    expect(board.events().map((e) => e.type)).toEqual(expect.arrayContaining(['intent_expired', 'reason_expired']));
  });
});
