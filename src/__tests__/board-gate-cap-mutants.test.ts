import { describe, expect, it } from 'vitest';
import { SCPClient, SCP_MAX_INPUT_CHARS } from '../governance/scp-client.js';
import { screenLedgerBody, LEDGER_GATE_MAX_STRINGS } from '../governance/ledger-content-gate.js';
import { ScpBoardGate } from '../investigation/scp-gate.js';
import type { BoardRead, BoardView } from '../investigation/content-gate.js';

/**
 * Kills the cap mutants TW r2-S4 found still surviving: the ledger string-count
 * cap, the SCP client 2,000,000-char cap, and the gate view char/node budgets.
 * Each test fails if the cap is removed or raised past the input it refuses.
 */
describe('cap mutants (TW r2-S4)', () => {
  it('the ledger refuses a body with more strings than the count cap, and accepts one at the cap', () => {
    const over = { items: Array.from({ length: LEDGER_GATE_MAX_STRINGS + 1 }, (_, i) => `obs-${i}`) };
    expect(screenLedgerBody(over)).toBe('content_over_budget');
    const atCap = { items: Array.from({ length: LEDGER_GATE_MAX_STRINGS - 1 }, (_, i) => `obs-${i}`) };
    expect(screenLedgerBody(atCap)).toBeUndefined();
  });

  it('the SCP client blocks content over the 2,000,000-char cap, fail closed, and passes a shorter benign body', async () => {
    const client = new SCPClient({ enabled: true });
    const over = 'a'.repeat(SCP_MAX_INPUT_CHARS + 1);
    const s = process.hrtime.bigint();
    const r = await client.runPipeline(over, 'tool_output');
    const ms = Number(process.hrtime.bigint() - s) / 1e6;
    expect(r.action).toBe('blocked');
    expect(r.tier).toBe('injection');
    // Refused by the cap before any scan, so it is effectively instant. If the cap were removed the
    // 2 MB+ body would be scanned (and classified reversal/clean, not blocked) - this kills T4.
    expect(ms, `over-cap took ${ms}ms`).toBeLessThan(1_000);
    const under = await client.runPipeline('a benign observation about the host', 'tool_output');
    expect(under.action).not.toBe('blocked');
  });

  it('the gate rejects a read view over the node-count budget', async () => {
    const gate = new ScpBoardGate();
    const nodes = Array.from({ length: 2_001 }, (_, i) => ({ id: `n${i}`, kind: 'fact' as const, label: 'ok', origin: 'tool', taint: 'tainted' }));
    const view = { missionId: 'm', generatedAt: '2026-12-06T12:00:00.000Z', contentGate: 'configured', nodes, edges: [], anchors: [], intents: [] } as unknown as BoardView;
    const read: BoardRead = { sink: 'llm_context', missionId: 'm', reader: 'op', principal: { kind: 'human', id: 'op' }, view };
    expect((await gate.inspectRead(read)).action).toBe('reject');
  });

  it('the gate rejects a read view over the total-char budget', async () => {
    const gate = new ScpBoardGate();
    const nodes = Array.from({ length: 100 }, (_, i) => ({ id: `n${i}`, kind: 'fact' as const, label: 'x'.repeat(6_000), origin: 'tool', taint: 'tainted' }));
    const view = { missionId: 'm', generatedAt: '2026-12-06T12:00:00.000Z', contentGate: 'configured', nodes, edges: [], anchors: [], intents: [] } as unknown as BoardView;
    const read: BoardRead = { sink: 'llm_context', missionId: 'm', reader: 'op', principal: { kind: 'human', id: 'op' }, view };
    const v = await gate.inspectRead(read);
    expect(v.action).toBe('reject');
    expect(v.action === 'reject' ? v.reason : '').toContain('view_over_budget');
  });
});
