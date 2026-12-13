import { describe, expect, it } from 'vitest';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { BoardError, InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import type { BoardEvent } from '../investigation/events.js';
import { BoardAuthority } from '../investigation/principals.js';
import { MemoryBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';

const CANARY = 'canary-91b2';

function leaks(err: unknown): boolean {
  const e = err as Error;
  return e.message.includes(CANARY) || JSON.stringify(e).includes(CANARY) || String(e).includes(CANARY);
}

describe('board errors carry fixed messages', () => {
  it('a gate reject reason stays out of the message but is in the hidden detail', async () => {
    const gate: BoardContentGate = {
      async inspectWrite() {
        return { action: 'reject', reason: `matched rule for ${CANARY}` };
      },
      async inspectRead() {
        return { action: 'reject', reason: `matched rule for ${CANARY}` };
      },
    };
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate });
    for (const attempt of [board.addHint({ by: op, text: 'h' }), board.read(op)]) {
      const err = (await attempt.catch((e: unknown) => e)) as BoardError;
      expect(err).toBeInstanceOf(BoardError);
      expect(err.code).toBe('content_rejected');
      expect(leaks(err)).toBe(false);
      expect(Object.keys(err)).not.toContain('detail');
      expect(err.detail).toEqual({ reason: `matched rule for ${CANARY}` });
    }
  });

  it('a store failure message is not echoed, now or later', async () => {
    class FailingStore extends MemoryBoardStore {
      override async append(_events: readonly BoardEvent[]): Promise<void> {
        throw new Error(`disk full at /secret/${CANARY}`);
      }
    }
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() }, new FailingStore());
    const first = await board.addHint({ by: op, text: 'h' }).catch((e: unknown) => e);
    const later = await board.addHint({ by: op, text: 'h2' }).catch((e: unknown) => e);
    for (const err of [first, later]) {
      expect(err).toMatchObject({ code: 'store_failed' });
      expect(leaks(err)).toBe(false);
    }
    expect(((first as BoardError).detail as Error).message).toContain(CANARY);
  });

  it('a risk-tier refusal reason does not echo the target', async () => {
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const target = `${CANARY}.example.invalid`;
    // The risk-tier gate has a narrower scope, so its med-tier scope check refuses (and its own reason names the target).
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [target], authority: auth, contentGate: allowAllGate(), riskTiers: new RiskTierGate(['other.example.test']) });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 'i', target, tool: 'port_scan', from: [goal.id] });
    const result = await board.claimIntent({ intentId: intent.id, by: a });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('risk-tier gate refused');
  });

  it('lease errors do not echo the intent id', async () => {
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const b = auth.worker('worker-b');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    const err = (await board.releaseIntent(intent.id, b).catch((e: unknown) => e)) as BoardError;
    expect(err.code).toBe('not_held');
    expect(err.message).not.toContain(intent.id);
  });
});
