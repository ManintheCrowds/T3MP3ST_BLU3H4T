/**
 * The write path's sanitize loop (S18) and its structured-field rule (S6) can
 * only be reached when sanitizeText misbehaves, because the real sanitizer is
 * idempotent after one pass. These tests replace it with a sanitizer that keeps
 * changing its input, to prove the gate fails closed instead of trusting it.
 */
import { describe, expect, it, vi } from 'vitest';

vi.mock('../governance/board-scanner.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../governance/board-scanner.js')>();
  return { ...real, sanitizeText: (text: string) => `${text}x` };
});

const { BoardAuthority } = await import('../investigation/principals.js');
const { ScpBoardGate } = await import('../investigation/scp-gate.js');

const AUTH = new BoardAuthority();
const worker = AUTH.worker('worker-a');
const write = (text: string, fields?: Record<string, string>) => ({ sink: 'state' as const, missionId: 'mission-1', kind: 'intent' as const, author: 'worker-a', principal: worker, origin: 'llm_worker' as const, text, fields });
const result = (tier: 'clean' | 'reversal') => ({ tier, rules: tier === 'reversal' ? ['hidden_unicode'] : [], budgetExhausted: false, encodedSecret: false });

describe('sanitize loop fails closed', () => {
  it('S18: a reversal that never reaches a fixed point is a block, not an allow', async () => {
    const gate = new ScpBoardGate({ engine: { id: 'always-reversal', policyVersion: 'x/1', degraded: false, scan: () => result('reversal') } });
    const v = await gate.inspectWrite(write('port 22 open'));
    expect(v.action).toBe('reject');
    expect((v as { reason: string }).reason).toMatch(/^scp_no_fixed_point:/);
    expect(gate.quarantined().map((q) => q.reason)).toContain('no_fixed_point');
  });

  it('S6: a structured field that sanitize would rewrite is refused, never stored changed', async () => {
    const engine = { id: 'field-reversal', policyVersion: 'x/2', degraded: false, scan: (t: string) => result(t === 'dns_lookup' ? 'reversal' : 'clean') };
    const gate = new ScpBoardGate({ engine });
    const v = await gate.inspectWrite(write('resolve the host', { tool: 'dns_lookup' }));
    expect(v.action).toBe('reject');
    expect((v as { reason: string }).reason).toMatch(/^scp_bad_field:/);
    // A field the engine finds clean passes unchanged.
    expect((await gate.inspectWrite(write('resolve the host', { tool: 'port_scan' }))).action).toBe('allow');
  });
});
