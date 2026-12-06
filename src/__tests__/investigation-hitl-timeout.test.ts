import { describe, expect, it, vi } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { InvestigationBoard } from '../investigation/board.js';
import { ClaimGate, DEFAULT_APPROVAL_TIMEOUT_MS } from '../investigation/claim-gate.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

const REQUEST = { missionId: 'mission-1', intentId: 'intent-1', worker: 'worker-a', target: 'app.example.invalid', tool: 'exploit_run' };

describe('an unanswered approval refuses by default', () => {
  it('waits 15 minutes, then refuses and withdraws the prompt', async () => {
    vi.useFakeTimers();
    try {
      // requestTimeoutMs 0: the HITL manager itself would wait forever.
      const hitl = new HITLGateManager({ autoApproveLow: false, requestTimeoutMs: 0 });
      const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl });
      let settled = false;
      const decision = gate.check(REQUEST).finally(() => (settled = true));
      await vi.advanceTimersByTimeAsync(DEFAULT_APPROVAL_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      expect(hitl.getPendingRequests()).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(2);
      expect(await decision).toMatchObject({ allowed: false, humanApproved: false });
      expect(hitl.getPendingRequests()).toHaveLength(0);
      expect(hitl.getResolvedRequests().at(-1)?.status).toBe('denied');
    } finally {
      vi.useRealTimers();
    }
  });

  it('a late approval after the timeout does not approve anything', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl, approvalTimeoutMs: 30 });
    const pending: string[] = [];
    hitl.on('governance:approval_needed', ({ request }) => pending.push(request.id));
    const decision = await gate.check(REQUEST);
    expect(decision.allowed).toBe(false);
    hitl.approve(pending[0], 'operator-a');
    expect(hitl.getResolvedRequests().find((r) => r.id === pending[0])?.status).toBe('denied');
  });

  it('rejects a non-positive timeout', () => {
    expect(() => new ClaimGate({ scope: [], approvalTimeoutMs: 0 })).toThrow();
    const auth = new BoardAuthority();
    expect(() => new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate(), approvalTimeoutMs: -1 })).toThrow();
  });

  it('the board passes its approvalTimeoutMs through', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const a = auth.worker('worker-a');
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), hitl, approvalTimeoutMs: 30 });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 'i', target: 'app.example.invalid', tool: 'exploit_run', from: [goal.id] });
    const result = await board.claimIntent({ intentId: intent.id, by: a });
    expect(result.ok).toBe(false);
    expect((await board.read(op)).intents[0].status).toBe('open');
  });
});
