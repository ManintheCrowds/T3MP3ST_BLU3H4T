import { describe, expect, it } from 'vitest';
import { RiskTierGate } from '../governance/risk-tiers.js';

describe('tool tier lookup is prototype-safe', () => {
  const gate = new RiskTierGate(['app.example.invalid']);

  for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf', '__defineGetter__', 'isPrototypeOf']) {
    it(`treats "${name}" as an unknown, high-tier tool`, async () => {
      expect(gate.getToolTier(name)).toBe('high');
      const result = await gate.checkGate(name, 'app.example.invalid');
      expect(result).toMatchObject({ allowed: false, requiresApproval: true, tier: 'high' });
    });
  }

  it('still resolves known tools', () => {
    expect(gate.getToolTier('port_scan')).toBe('med');
    expect(gate.getToolTier('sqli_scan')).toBe('high');
  });
});
