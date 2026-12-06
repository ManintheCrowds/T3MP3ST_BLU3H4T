import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BOARD_EVENT_TYPES } from '../investigation/events.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

async function setup() {
  let now = Date.parse('2026-12-06T12:00:00.000Z');
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const a = auth.worker('worker-a');
  const b = auth.worker('worker-b');
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), claimTtlMs: 1_000, clock: () => now });
  const goal = await board.addGoal({ by: op, text: 'g' });
  await board.acquireReason(a);
  const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  return { board, a, b, intent, advance: (ms: number) => (now += ms) };
}

describe('claim refusals', () => {
  it('reports each refusal with its own wording', async () => {
    const { board, a, b, intent } = await setup();
    expect(await board.claimIntent({ intentId: 'missing', by: a })).toEqual({ ok: false, reason: 'no such intent' });
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    expect(await board.claimIntent({ intentId: intent.id, by: a })).toEqual({ ok: false, reason: 'you already hold this intent' });
    expect(await board.claimIntent({ intentId: intent.id, by: b })).toEqual({ ok: false, reason: 'another worker holds this intent' });
    await board.concludeIntent(intent.id, a);
    expect(await board.claimIntent({ intentId: intent.id, by: b })).toEqual({ ok: false, reason: 'intent is finished' });
    await expect(board.concludeIntent(intent.id, a)).rejects.toMatchObject({ message: 'intent is finished' });
    await expect(board.heartbeatIntent('missing', a)).rejects.toMatchObject({ message: 'no such intent' });
  });

  it('a stale lease does not block a new claim, and its expiry is journaled first', async () => {
    const { board, a, b, intent, advance } = await setup();
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    advance(1_000);
    expect((await board.claimIntent({ intentId: intent.id, by: b })).ok).toBe(true);
    const types = board.events().map((e) => e.type);
    expect(types.indexOf('intent_expired')).toBeLessThan(types.lastIndexOf('intent_claimed'));
  });

  it('names the finishing event intent_finished', () => {
    expect(BOARD_EVENT_TYPES).toContain('intent_finished');
    expect(BOARD_EVENT_TYPES).not.toContain('intent_concluded');
  });
});
