import { describe, expect, it } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { InvestigationBoard } from '../investigation/board.js';
import { ClaimGate } from '../investigation/claim-gate.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

const REQUEST = { missionId: 'mission-1', intentId: 'intent-1', worker: 'worker-a', target: 'app.example.invalid', tool: 'exploit_run' };

describe('one approval prompt per intent at a time', () => {
  it('20 racing workers produce one prompt; the rest are refused at once', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl });
    const checks = Array.from({ length: 20 }, (_, i) => gate.check({ ...REQUEST, worker: `worker-${i}` }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(hitl.getPendingRequests()).toHaveLength(1);
    const pending = hitl.getPendingRequests()[0];
    expect(pending.operatorId).toBe('worker-0');
    hitl.approve(pending.id, 'operator-a');
    const decisions = await Promise.all(checks);
    expect(decisions.filter((d) => d.allowed)).toHaveLength(1);
    expect(decisions[0]).toMatchObject({ allowed: true, humanApproved: true });
    expect(decisions.slice(1).every((d) => !d.allowed && d.reason === 'approval already pending for this intent')).toBe(true);
  });

  it('a new prompt is allowed once the previous one is answered', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl });
    const first = gate.check(REQUEST);
    await new Promise((resolve) => setTimeout(resolve, 0));
    hitl.deny(hitl.getPendingRequests()[0].id);
    expect((await first).allowed).toBe(false);
    const second = gate.check(REQUEST);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(hitl.getPendingRequests()).toHaveLength(1);
    hitl.approve(hitl.getPendingRequests()[0].id);
    expect((await second).allowed).toBe(true);
  });

  it('different intents prompt independently', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl });
    const a = gate.check(REQUEST);
    const b = gate.check({ ...REQUEST, intentId: 'intent-2' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(hitl.getPendingRequests()).toHaveLength(2);
    for (const r of hitl.getPendingRequests()) hitl.deny(r.id);
    await Promise.all([a, b]);
  });

  it('on the board, racing claims for a high-tier intent raise one prompt', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const workers = Array.from({ length: 20 }, (_, i) => auth.worker(`worker-${i}`));
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), hitl, limits: { writesPerWindow: 1_000 } });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(workers[0]);
    const intent = await board.proposeIntent({ by: workers[0], text: 'i', target: 'app.example.invalid', tool: 'exploit_run', from: [goal.id] });
    const claims = workers.map((by) => board.claimIntent({ intentId: intent.id, by }));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(hitl.getPendingRequests()).toHaveLength(1);
    hitl.approve(hitl.getPendingRequests()[0].id, 'operator-a');
    const results = await Promise.all(claims);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
  });
});
