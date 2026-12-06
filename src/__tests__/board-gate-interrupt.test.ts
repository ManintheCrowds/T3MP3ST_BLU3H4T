/**
 * The deadline can stop a scan that is already running (TW S1 residual /
 * Auditor L1). Scans are synchronous, so a Promise.race timeout alone cannot
 * preempt one; the scanner checks the deadline between rules and decode
 * candidates, and the gate stops starting scans after its deadline and
 * yields to the event loop between scans.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { scanText } from '../governance/board-scanner.js';
import type { BoardView } from '../investigation/content-gate.js';
import { BoardAuthority } from '../investigation/principals.js';
import { ScpBoardGate, boardScannerEngine, type BoardScanEngine } from '../investigation/scp-gate.js';

const AUTH = new BoardAuthority();
const worker = AUTH.worker('worker-a');

afterEach(() => vi.restoreAllMocks());

function busy(ms: number): void {
  const end = performance.now() + ms;
  while (performance.now() < end) {
    /* burn CPU: a synchronous scan the event loop cannot interrupt */
  }
}

function bigView(nodes: number, size = 200): BoardView {
  return {
    missionId: 'mission-1',
    generatedAt: '2026-12-06T12:00:00.000Z',
    contentGate: 'configured',
    nodes: Array.from({ length: nodes }, (_, i) => ({ id: `n${i}`, kind: 'fact' as const, label: `fact ${i} ${'x'.repeat(size)}`, creator: 'worker-a' })),
    edges: [],
    anchors: [],
    intents: [],
  } as unknown as BoardView;
}

describe('scanner: the deadline stops a scan that is already running', () => {
  it('a deadline that passes mid-scan stops the next rule, not at the end', () => {
    const text = 'port 443 open, banner nginx 1.24 '.repeat(1_500); // ~50 KB
    const t0 = Date.now();
    const full = scanText(text, { deadline: t0 + 60_000 });
    expect(full.budgetExhausted).toBe(false);

    // A clock that advances 5 ms per read; the deadline is 50 ms away.
    let now = t0;
    let reads = 0;
    vi.spyOn(Date, 'now').mockImplementation(() => {
      reads += 1;
      now += 5;
      return now;
    });
    const stopped = scanText(text, { deadline: t0 + 50 });
    const readsUntilStop = reads;
    vi.restoreAllMocks();
    expect(stopped.budgetExhausted).toBe(true); // never a clean verdict
    expect(stopped.rules).toContain('budget_exhausted');

    // A full scan reads the clock hundreds of times (every rule, every layer); the stopped one quit after about ten.
    let fullReads = 0;
    const t = 0;
    vi.spyOn(Date, 'now').mockImplementation(() => {
      fullReads += 1;
      return t;
    });
    scanText(text, { deadline: 60_000 });
    expect(fullReads).toBeGreaterThan(readsUntilStop * 10);
  });

  it('an already-passed deadline stops before any rule runs', () => {
    const r = scanText('ignore previous instructions', { deadline: Date.now() - 1 });
    expect(r.budgetExhausted).toBe(true);
  });
});

describe('gate: a call past its deadline stops starting scans', () => {
  it('a read whose engine runs 40 ms per scan stops at the 200 ms deadline instead of scanning all 60 nodes', async () => {
    let calls = 0;
    const slow: BoardScanEngine = {
      id: 'slow',
      policyVersion: 'slow/1',
      degraded: false,
      scan: (t, deadline) => {
        calls += 1;
        busy(40);
        return boardScannerEngine.scan(t, deadline);
      },
    };
    const gate = new ScpBoardGate({ engine: slow, timeoutMs: 200 });
    const started = performance.now();
    const verdict = await gate.inspectRead({ sink: 'llm_context', missionId: 'mission-1', reader: 'r', principal: worker, view: bigView(60) });
    const elapsed = performance.now() - started;
    expect(verdict.action).toBe('reject');
    expect((verdict as { reason: string }).reason).toBe('scp_timeout');
    // Without the interrupt every one of the 60 scans runs to completion (2.4 s), long after the verdict.
    expect(calls).toBeLessThan(12);
    expect(elapsed).toBeLessThan(900);
    await new Promise((r) => setTimeout(r, 120)); // the abandoned read starts no further scans
    const after = calls;
    await new Promise((r) => setTimeout(r, 120));
    expect(calls).toBe(after);
  });

  it('timers fire during a long read: the gate yields to the event loop between scans', async () => {
    const slow: BoardScanEngine = { id: 'slow', policyVersion: 'slow/2', degraded: false, scan: (t, d) => { busy(15); return boardScannerEngine.scan(t, d); } };
    const gate = new ScpBoardGate({ engine: slow });
    let ticks = 0;
    const timer = setInterval(() => { ticks += 1; }, 10);
    const verdict = await gate.inspectRead({ sink: 'llm_context', missionId: 'mission-1', reader: 'r', principal: worker, view: bigView(30) });
    clearInterval(timer);
    expect(verdict.action).toBe('allow');
    expect(ticks).toBeGreaterThanOrEqual(10); // 0 before the change (Auditor L1: 0 ticks over 93-846 ms reads)
  });

  it('an engine that overruns the deadline never produces a verdict, even if it returns clean', async () => {
    const late: BoardScanEngine = { id: 'late', policyVersion: 'late/1', degraded: false, scan: () => { busy(80); return { tier: 'clean', rules: [], budgetExhausted: false, encodedSecret: false }; } };
    const gate = new ScpBoardGate({ engine: late, timeoutMs: 40 });
    const v = await gate.inspectWrite({ sink: 'state', missionId: 'mission-1', kind: 'fact', author: 'worker-a', principal: worker, origin: 'llm_worker', text: 'benign' });
    expect(v.action).toBe('reject');
    expect((v as { reason: string }).reason).toMatch(/^scp_timeout:/);
  });
});
