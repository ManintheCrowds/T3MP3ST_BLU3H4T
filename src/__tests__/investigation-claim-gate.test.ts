import { describe, expect, it, vi } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { ClaimGate, type ClaimRequest } from '../investigation/claim-gate.js';

const SCOPE = ['app.example.invalid', '.lab.example.invalid'];

function request(overrides: Partial<ClaimRequest> = {}): ClaimRequest {
  return {
    missionId: 'mission-1',
    intentId: 'intent-1',
    worker: 'worker-a',
    target: 'app.example.invalid',
    tool: 'dns_lookup',
    ...overrides,
  };
}

function approvingHitl(answer: boolean) {
  const hitl = new HITLGateManager({ autoApproveLow: false });
  hitl.on('governance:approval_needed', ({ request: pending }) => {
    if (answer) hitl.approve(pending.id, 'operator-a');
    else hitl.deny(pending.id, 'not today');
  });
  return hitl;
}

describe('claim gate', () => {
  it('allows a low-tier tool against an in-scope target', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request());
    expect(decision).toEqual({ allowed: true, tier: 'low', humanApproved: false });
  });

  it('allows a med-tier tool against a suffix-scoped target', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request({ tool: 'port_scan', target: 'db.lab.example.invalid' }));
    expect(decision.allowed).toBe(true);
    expect(decision.tier).toBe('med');
  });

  it('refuses an out-of-scope target even for a low-tier tool', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request({ target: 'other.example.invalid' }));
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toMatch(/not in authorized scope/);
  });

  it('refuses an IP target that is not listed in scope', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request({ target: '192.0.2.10' }));
    expect(decision.allowed).toBe(false);
  });

  it('refuses everything when the scope is empty', async () => {
    const decision = await new ClaimGate({ scope: [] }).check(request());
    expect(decision.allowed).toBe(false);
  });

  it('refuses an empty target or tool', async () => {
    const gate = new ClaimGate({ scope: SCOPE });
    expect((await gate.check(request({ target: '' }))).allowed).toBe(false);
    expect((await gate.check(request({ tool: '' }))).allowed).toBe(false);
  });

  it('refuses a high-tier tool when no HITL gate is configured', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request({ tool: 'sqli_scan' }));
    expect(decision).toMatchObject({ allowed: false, tier: 'high', reason: expect.stringMatching(/APPROVAL_NEEDED/) });
  });

  it('treats an unknown tool as high tier', async () => {
    const decision = await new ClaimGate({ scope: SCOPE }).check(request({ tool: 'mystery_tool' }));
    expect(decision).toMatchObject({ allowed: false, tier: 'high' });
  });

  it('allows a high-tier claim only after a human approves it', async () => {
    const hitl = approvingHitl(true);
    const asked = vi.fn();
    hitl.on('governance:approval_needed', asked);
    const decision = await new ClaimGate({ scope: SCOPE, hitl }).check(request({ tool: 'sqli_scan', workerArchetype: 'validator' }));
    expect(decision).toEqual({ allowed: true, tier: 'high', humanApproved: true });
    expect(asked).toHaveBeenCalledTimes(1);
    expect(asked.mock.calls[0][0].request).toMatchObject({ operatorId: 'worker-a', operatorArchetype: 'validator', tool: 'sqli_scan', riskTier: 'high' });
  });

  it('refuses a high-tier claim the human denies', async () => {
    const decision = await new ClaimGate({ scope: SCOPE, hitl: approvingHitl(false) }).check(request({ tool: 'sqli_scan' }));
    expect(decision).toMatchObject({ allowed: false, humanApproved: false, reason: 'HITL: approval denied' });
  });

  it('does not ask a human about an out-of-scope high-tier claim', async () => {
    const hitl = new HITLGateManager();
    const spy = vi.spyOn(hitl, 'requestApproval');
    const decision = await new ClaimGate({ scope: SCOPE, hitl }).check(request({ tool: 'sqli_scan', target: 'other.example.invalid' }));
    expect(decision.allowed).toBe(false);
    expect(spy).not.toHaveBeenCalled();
  });

  it('fails closed when the HITL gate throws', async () => {
    const hitl = new HITLGateManager();
    vi.spyOn(hitl, 'requestApproval').mockRejectedValue(new Error('ui offline'));
    const decision = await new ClaimGate({ scope: SCOPE, hitl }).check(request({ tool: 'sqli_scan' }));
    expect(decision.allowed).toBe(false);
  });

  it('keeps a caller-supplied risk gate scope check in force', async () => {
    const riskTiers = new RiskTierGate(['app.example.invalid']);
    const gate = new ClaimGate({ scope: SCOPE, riskTiers });
    const decision = await gate.check(request({ tool: 'port_scan', target: 'db.lab.example.invalid' }));
    expect(decision.allowed).toBe(false);
    expect(riskTiers.getAuditLog().at(-1)?.outcome).toBe('blocked');
  });
});
