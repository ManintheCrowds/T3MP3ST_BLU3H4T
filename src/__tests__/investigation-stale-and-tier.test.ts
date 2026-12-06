import { describe, expect, it } from 'vitest';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { InvestigationBoard } from '../investigation/board.js';
import { ClaimGate } from '../investigation/claim-gate.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

const T0 = Date.parse('2026-12-06T12:00:00.000Z');

async function claimedBoard(riskTiers?: RiskTierGate) {
  let now = T0;
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const a = auth.worker('worker-a');
  const board = new InvestigationBoard({
    missionId: 'mission-1',
    scope: ['app.example.invalid'],
    authority: auth,
    contentGate: allowAllGate(),
    claimTtlMs: 1_000,
    clock: () => now,
    riskTiers,
  });
  const goal = await board.addGoal({ by: op, text: 'g' });
  await board.acquireReason(a);
  const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(a);
  return { board, op, a, intent, advance: (ms: number) => (now += ms) };
}

describe('a stale claim that has not been reaped yet', () => {
  it('cannot conclude the intent', async () => {
    const { board, op, a, intent, advance } = await claimedBoard();
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    advance(1_000);
    await expect(board.concludeIntent(intent.id, a)).rejects.toMatchObject({ code: 'expired' });
    const view = await board.read(op);
    expect(view.intents[0].status).toBe('open');
    expect(board.events().some((e) => e.type === 'intent_concluded')).toBe(false);
  });

  it('cannot record a fact or heartbeat', async () => {
    const { board, a, intent, advance } = await claimedBoard();
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    advance(1_500);
    await expect(board.recordFact({ intentId: intent.id, by: a, text: 'late' })).rejects.toMatchObject({ code: 'not_held' });
    await expect(board.heartbeatIntent(intent.id, a)).rejects.toMatchObject({ code: 'expired' });
  });
});

class ThrowingTiers extends RiskTierGate {
  override async checkGate(): Promise<never> {
    throw new Error('tier service down');
  }
}

describe('a risk-tier gate that throws refuses the claim', () => {
  it('at the claim gate', async () => {
    const gate = new ClaimGate({ scope: ['app.example.invalid'], riskTiers: new ThrowingTiers(['app.example.invalid']) });
    const decision = await gate.check({ missionId: 'mission-1', intentId: 'intent-1', worker: 'worker-a', target: 'app.example.invalid', tool: 'dns_lookup' });
    expect(decision.allowed).toBe(false);
    expect(decision.humanApproved).toBe(false);
  });

  it('on the board, leaving the intent open', async () => {
    const { board, op, a, intent } = await claimedBoard(new ThrowingTiers(['app.example.invalid']));
    const result = await board.claimIntent({ intentId: intent.id, by: a });
    expect(result.ok).toBe(false);
    expect((await board.read(op)).intents[0].status).toBe('open');
  });
});
