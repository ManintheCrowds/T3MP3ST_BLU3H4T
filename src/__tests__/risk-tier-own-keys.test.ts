/**
 * RiskTierGate reads only its own risk map (Threat_Watch #10 r1 L1): prototype names are unknown tools,
 * so they are high tier and need a human, never a non-tier value that is denied only by accident.
 */
import { describe, it, expect } from 'vitest';
import { RiskTierGate } from '../governance/risk-tiers.js';

describe('RiskTierGate — own keys only (TW #10 L1)', () => {
  const gate = new RiskTierGate(['app.example.invalid']);

  it('prototype member names are unknown tools: high tier, not registered', async () => {
    for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf']) {
      expect(gate.getToolTier(name), name).toBe('high');
      expect(gate.isRegisteredTool(name), name).toBe(false);
      const g = await gate.checkGate(name, 'app.example.invalid');
      expect(g.tier, name).toBe('high');
      expect(g.allowed, name).toBe(false);
      expect(g.requiresApproval, name).toBe(true);
    }
  });

  it('registered tools keep their tier', () => {
    expect(gate.isRegisteredTool('dns_lookup')).toBe(true);
    expect(gate.getToolTier('dns_lookup')).toBe('low');
    expect(gate.getToolTier('not_a_tool')).toBe('high');
    expect(gate.getToolTier(undefined as unknown as string)).toBe('high');
  });
});
