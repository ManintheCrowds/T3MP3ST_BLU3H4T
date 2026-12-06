import { describe, expect, it } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { ClaimGate } from '../investigation/claim-gate.js';

/** A HITL manager whose approval call resolves to an arbitrary value. */
class OddHitl extends HITLGateManager {
  constructor(private readonly answer: unknown) {
    super({ autoApproveLow: false });
  }
  override async requestApproval(): Promise<boolean> {
    return this.answer as boolean;
  }
}

const REQUEST = { missionId: 'mission-1', intentId: 'intent-1', worker: 'worker-a', target: 'app.example.invalid', tool: 'exploit_run' };

describe('HITL approval must be exactly true', () => {
  for (const answer of ['yes', 'true', 1, {}, [], 'approved', Number.POSITIVE_INFINITY]) {
    it(`refuses a truthy non-boolean answer: ${JSON.stringify(answer)}`, async () => {
      const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl: new OddHitl(answer) });
      const decision = await gate.check(REQUEST);
      expect(decision.allowed).toBe(false);
      expect(decision.humanApproved).toBe(false);
    });
  }

  it('allows a literal true', async () => {
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl: new OddHitl(true) });
    expect(await gate.check(REQUEST)).toMatchObject({ allowed: true, humanApproved: true, tier: 'high' });
  });
});
