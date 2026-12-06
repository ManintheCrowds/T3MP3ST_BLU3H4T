/**
 * WorkerPool — priority ordering, per-task timeouts, caps, health, benching and the pre-spawn admit gate.
 * Spawning is replaced by a fake runner; one end-to-end test uses a fake `claude` script on PATH.
 */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { WorkerPool, createGovernedAdmit } from '../agent/local-agents.js';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { HITLGateManager } from '../governance/hitl.js';
import type { AgentDetection, AgentRunResult, LocalAgentId, PoolTask, WorkerPoolDeps } from '../agent/local-agents.js';

const det = (id: LocalAgentId, ready = true): AgentDetection => ({
  id, label: id, vendor: 'x', bin: id, blurb: '', invokeHint: '', installed: ready, authed: ready, ready,
});
const detectAll = (ready: LocalAgentId[] = ['claude', 'codex', 'hermes']) => async (): Promise<AgentDetection[]> =>
  (['claude', 'codex', 'hermes'] as LocalAgentId[]).map((id) => det(id, ready.includes(id)));

interface Call { agent: string; prompt: string; timeoutMs?: number; }
function fakeRunner(behave: (c: Call) => Promise<AgentRunResult> | AgentRunResult = () => ({ ok: true, latencyMs: 1, output: 'out' })) {
  const calls: Call[] = [];
  let live = 0, maxLive = 0;
  const liveByAgent = new Map<string, number>(); const maxByAgent = new Map<string, number>();
  const run: WorkerPoolDeps['run'] = async (agent, prompt, o) => {
    const c = { agent, prompt, timeoutMs: o.timeoutMs };
    calls.push(c);
    live++; maxLive = Math.max(maxLive, live);
    const now = (liveByAgent.get(agent) ?? 0) + 1;
    liveByAgent.set(agent, now);
    maxByAgent.set(agent, Math.max(maxByAgent.get(agent) ?? 0, now));
    try { return await behave(c); } finally { live--; liveByAgent.set(agent, (liveByAgent.get(agent) ?? 1) - 1); }
  };
  return { run, calls, maxLive: () => maxLive, maxByAgent: (a: string) => maxByAgent.get(a) ?? 0 };
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const task = (id: string, extra: Partial<PoolTask> = {}): PoolTask => ({ id, prompt: `p-${id}`, ...extra });

describe('WorkerPool — priority ordering', () => {
  it('runs higher priority first and ties first-come-first-served', async () => {
    const f = fakeRunner(async () => { await sleep(5); return { ok: true, latencyMs: 5, output: 'x' }; });
    const pool = new WorkerPool({ concurrency: 1, agents: { claude: { maxRunning: 1 } }, deps: { run: f.run, detect: detectAll(['claude']) } });
    await pool.runAll([task('low', { priority: 1 }), task('high', { priority: 9 }), task('mid-a', { priority: 5 }), task('mid-b', { priority: 5 }), task('default')]);
    expect(f.calls.map((c) => c.prompt)).toEqual(['p-high', 'p-mid-a', 'p-mid-b', 'p-low', 'p-default']);
  });

  it('a busy pinned agent does not block runnable lower-priority work on another agent', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const f = fakeRunner(async (c) => { if (c.prompt === 'p-first') await gate; return { ok: true, latencyMs: 1, output: c.prompt }; });
    const pool = new WorkerPool({ concurrency: 4, agents: { claude: { maxRunning: 1 } }, deps: { run: f.run, detect: detectAll() } });
    const p1 = pool.submit(task('first', { agent: 'claude', priority: 9 }));
    const p2 = pool.submit(task('blocked', { agent: 'claude', priority: 8 }));
    const p3 = pool.submit(task('free', { agent: 'codex', priority: 1 }));
    expect((await p3).outcome).toBe('ok');
    expect(f.calls.map((c) => c.prompt)).toEqual(['p-first', 'p-free']); // 'blocked' still waits on claude
    release();
    await Promise.all([p1, p2]);
    expect(f.calls.map((c) => c.prompt)).toEqual(['p-first', 'p-free', 'p-blocked']);
  });
});

describe('WorkerPool — caps and agent selection', () => {
  it('honours the global concurrency cap and per-agent maxRunning', async () => {
    const f = fakeRunner(async () => { await sleep(15); return { ok: true, latencyMs: 15, output: 'x' }; });
    const pool = new WorkerPool({ concurrency: 3, agents: { claude: { maxRunning: 2 }, codex: { maxRunning: 1 }, hermes: { maxRunning: 1 } }, deps: { run: f.run, detect: detectAll() } });
    await pool.runAll(Array.from({ length: 10 }, (_, i) => task(`t${i}`)));
    expect(f.maxLive()).toBeLessThanOrEqual(3);
    expect(f.maxByAgent('claude')).toBeLessThanOrEqual(2);
    expect(f.maxByAgent('codex')).toBeLessThanOrEqual(1);
    expect(f.maxByAgent('hermes')).toBeLessThanOrEqual(1);
    expect(f.calls.length).toBe(10);
  });

  it('prefers the highest-priority ready agent and spills to the next when its slots are full', async () => {
    const f = fakeRunner(async () => { await sleep(20); return { ok: true, latencyMs: 20, output: 'x' }; });
    const pool = new WorkerPool({ concurrency: 4, agents: { claude: { maxRunning: 1 }, codex: { maxRunning: 1 } }, deps: { run: f.run, detect: detectAll(['claude', 'codex']) } });
    await pool.runAll([task('a'), task('b'), task('c')]);
    expect(f.calls.slice(0, 2).map((c) => c.agent)).toEqual(['claude', 'codex']);
    expect(f.calls.every((c) => c.agent === 'claude' || c.agent === 'codex')).toBe(true);
  });

  it('honours an agent priority override', async () => {
    const f = fakeRunner();
    const pool = new WorkerPool({ agents: { hermes: { priority: 99 } }, deps: { run: f.run, detect: detectAll() } });
    await pool.submit(task('a'));
    expect(f.calls[0].agent).toBe('hermes');
  });
});

describe('WorkerPool — health check', () => {
  it('never uses an agent that is not ready', async () => {
    const f = fakeRunner();
    const pool = new WorkerPool({ deps: { run: f.run, detect: detectAll(['codex']) } });
    await pool.runAll([task('a'), task('b')]);
    expect(f.calls.every((c) => c.agent === 'codex')).toBe(true);
    expect(pool.eligibleAgents()).toEqual(['codex']);
  });

  it('fails tasks cleanly when no agent is ready, or the pinned agent is not', async () => {
    const f = fakeRunner();
    const none = new WorkerPool({ deps: { run: f.run, detect: detectAll([]) } });
    const r1 = await none.submit(task('a'));
    expect(r1.outcome).toBe('failed');
    expect(r1.error).toMatch(/no ready agent/);
    const some = new WorkerPool({ deps: { run: f.run, detect: detectAll(['claude']) } });
    const r2 = await some.submit(task('b', { agent: 'hermes' }));
    expect(r2.outcome).toBe('failed');
    expect(r2.error).toMatch(/not ready/);
    expect(f.calls.length).toBe(0);
  });

  it('treats a throwing detector as "nothing ready" rather than crashing', async () => {
    const f = fakeRunner();
    const pool = new WorkerPool({ deps: { run: f.run, detect: async () => { throw new Error('boom'); } } });
    expect((await pool.submit(task('a'))).outcome).toBe('failed');
  });

  it('benches an agent after consecutive hard failures but not after timeouts', async () => {
    const f = fakeRunner(async (c) => (c.agent === 'claude'
      ? { ok: false, latencyMs: 1, output: '', error: 'exit 1' }
      : { ok: false, latencyMs: 1, output: 'partial', error: 'timed out after 5ms', timedOut: true }));
    const pool = new WorkerPool({ concurrency: 1, maxConsecutiveFailures: 2, deps: { run: f.run, detect: detectAll(['claude', 'codex']) } });
    await pool.submit(task('a')); await pool.submit(task('b'));
    expect(pool.isBenched('claude')).toBe(true);
    const r = await pool.submit(task('c'));
    expect(r.agent).toBe('codex'); // rotated off the benched agent
    for (let i = 0; i < 5; i++) await pool.submit(task(`t${i}`));
    expect(pool.isBenched('codex')).toBe(false); // timeouts never bench
  });
});

describe('WorkerPool — per-task timeouts', () => {
  it('passes each task its own timeout, the pool default otherwise, and clamps extremes', async () => {
    const f = fakeRunner();
    const pool = new WorkerPool({ defaultTimeoutMs: 7000, deps: { run: f.run, detect: detectAll(['claude']) } });
    await pool.runAll([task('own', { timeoutMs: 1234 }), task('default'), task('huge', { timeoutMs: 1e12 }), task('tiny', { timeoutMs: -5 })]);
    const by = (p: string) => f.calls.find((c) => c.prompt === p)?.timeoutMs;
    expect(by('p-own')).toBe(1234);
    expect(by('p-default')).toBe(7000);
    expect(by('p-huge')).toBe(3_600_000);
    expect(by('p-tiny')).toBe(1);
  });

  it('reports a timed-out run as timed_out with its partial output and notes', async () => {
    const f = fakeRunner(() => ({ ok: false, latencyMs: 9, output: 'partial text', error: 'timed out after 9ms', timedOut: true, notes: 'a note' }));
    const pool = new WorkerPool({ deps: { run: f.run, detect: detectAll(['claude']) } });
    const r = await pool.submit(task('a', { timeoutMs: 9 }));
    expect(r.outcome).toBe('timed_out');
    expect(r.output).toBe('partial text');
    expect(r.notes).toBe('a note');
    expect(r.history).toHaveLength(1);
    expect(r.history[0].outcome).toBe('timed_out');
  });

  it('kills a really hung child (fake CLI on PATH) and returns the partial output', async () => {
    if (process.platform === 'win32') return;
    const dir = mkdtempSync(join(tmpdir(), 't3mp3st-pool-agent-'));
    const saved = process.env.PATH;
    try {
      writeFileSync(join(dir, 'claude'), '#!/bin/sh\necho partial-from-hung-child\nexec sleep 30\n');
      chmodSync(join(dir, 'claude'), 0o755);
      process.env.PATH = `${dir}:${saved}`;
      const pool = new WorkerPool({ deps: { detect: detectAll(['claude']) } });
      const t0 = Date.now();
      const r = await pool.submit(task('hung', { timeoutMs: 500 }));
      expect(Date.now() - t0).toBeLessThan(5000);
      expect(r.outcome).toBe('timed_out');
      expect(r.output).toContain('partial-from-hung-child');
    } finally {
      process.env.PATH = saved;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('WorkerPool — admit gate', () => {
  it('denies a task before any spawn, with the gate\'s reason', async () => {
    const f = fakeRunner();
    const pool = new WorkerPool({ admit: () => ({ allow: false, reason: 'target not in scope' }), deps: { run: f.run, detect: detectAll(['claude']) } });
    const r = await pool.submit(task('a'));
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toBe('target not in scope');
    expect(f.calls.length).toBe(0);
  });

  it('is fail-closed: a throwing, rejecting, timing-out or malformed gate denies', async () => {
    const f = fakeRunner();
    const mk = (admit: never) => new WorkerPool({ admit, admitTimeoutMs: 30, deps: { run: f.run, detect: detectAll(['claude']) } });
    const bad: unknown[] = [
      () => { throw new Error('gate exploded'); },
      async () => { throw new Error('gate rejected'); },
      () => new Promise(() => { /* never answers */ }),
      () => undefined,
      () => ({ allow: 'yes' }),
      () => ({ allow: false }),
    ];
    for (const g of bad) {
      const r = await mk(g as never).submit(task('a'));
      expect(r.outcome).toBe('rejected');
      expect(r.reason).toBeTruthy();
    }
    expect(f.calls.length).toBe(0);
  });

  it('sees the task, chosen agent, attempt and stage; allowed tasks run', async () => {
    const f = fakeRunner();
    const seen: unknown[] = [];
    const pool = new WorkerPool({ admit: (req) => { seen.push({ id: req.task.id, agent: req.agent, attempt: req.attempt, stage: req.stage, meta: req.task.meta }); return { allow: true }; }, deps: { run: f.run, detect: detectAll(['codex']) } });
    const r = await pool.submit(task('a', { meta: { target: 'host.example.invalid' } }));
    expect(r.outcome).toBe('ok');
    expect(seen).toEqual([{ id: 'a', agent: 'codex', attempt: 1, stage: 'run', meta: { target: 'host.example.invalid' } }]);
  });

  it('a slow human approval holds only its own slot, not the whole pool', async () => {
    let approve!: () => void;
    const approval = new Promise<void>((r) => { approve = r; });
    const f = fakeRunner();
    const pool = new WorkerPool({
      concurrency: 2, agents: { claude: { maxRunning: 2 } },
      admit: async (req) => { if (req.task.id === 'needs-human') await approval; return { allow: true }; },
      deps: { run: f.run, detect: detectAll(['claude']) },
    });
    const slow = pool.submit(task('needs-human', { priority: 9 }));
    const quick = await pool.submit(task('routine'));
    expect(quick.outcome).toBe('ok');
    approve();
    expect((await slow).outcome).toBe('ok');
  });
});

describe('WorkerPool — validation, drain, idle', () => {
  it('treats output that fails validate as failed work, and a throwing validator likewise', async () => {
    const f = fakeRunner(() => ({ ok: true, latencyMs: 1, output: 'not json' }));
    const pool = new WorkerPool({ deps: { run: f.run, detect: detectAll(['claude']) } });
    const r1 = await pool.submit(task('a', { validate: (s) => { JSON.parse(s); return true; } }));
    expect(r1.outcome).toBe('failed');
    expect(r1.error).toMatch(/validation/);
    expect(r1.history[0].outcome).toBe('unusable');
    const r2 = await pool.submit(task('b', { validate: (s) => s.includes('not') }));
    expect(r2.outcome).toBe('ok');
  });

  it('drain cancels pending work only, and idle resolves when everything settles', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const f = fakeRunner(async () => { await gate; return { ok: true, latencyMs: 1, output: 'x' }; });
    const pool = new WorkerPool({ concurrency: 1, agents: { claude: { maxRunning: 1 } }, deps: { run: f.run, detect: detectAll(['claude']) } });
    const a = pool.submit(task('running'));
    await sleep(30);
    const b = pool.submit(task('queued-1'));
    const c = pool.submit(task('queued-2'));
    await sleep(30);
    expect(pool.drain('operator stop')).toBe(2);
    const [rb, rc] = await Promise.all([b, c]);
    expect(rb.outcome).toBe('cancelled');
    expect(rc.reason).toBe('operator stop');
    release();
    expect((await a).outcome).toBe('ok');
    await pool.idle();
    expect(pool.stats()).toEqual({ pending: 0, running: 0, benched: [] });
    expect(f.calls.length).toBe(1);
  });
});

describe('createGovernedAdmit — scope, risk tier and human approval on every spawn', () => {
  const mkPool = (gate: RiskTierGate, hitl: HITLGateManager | undefined, f: ReturnType<typeof fakeRunner>) =>
    new WorkerPool({ admit: createGovernedAdmit({ gate, hitl }), admitTimeoutMs: 5000, deps: { run: f.run, detect: detectAll(['claude']) } });

  it('allows a low-tier tool, scope-checks a med-tier one, and refuses ungoverned tasks', async () => {
    const gate = new RiskTierGate(['.example.invalid']);
    const f = fakeRunner();
    const pool = mkPool(gate, undefined, f);
    expect((await pool.submit(task('low', { meta: { tool: 'dns_lookup' } }))).outcome).toBe('ok');
    expect((await pool.submit(task('in', { meta: { tool: 'port_scan', target: 'host.example.invalid' } }))).outcome).toBe('ok');
    const out = await pool.submit(task('out', { meta: { tool: 'port_scan', target: 'host.other.invalid' } }));
    expect(out.outcome).toBe('rejected');
    expect(out.reason).toMatch(/not in authorized scope/);
    const noTarget = await pool.submit(task('nt', { meta: { tool: 'port_scan' } }));
    expect(noTarget.outcome).toBe('rejected');
    expect(noTarget.reason).toMatch(/no target/);
    const ungoverned = await pool.submit(task('ug'));
    expect(ungoverned.outcome).toBe('rejected');
    expect(ungoverned.reason).toMatch(/no governed tool/);
    expect(f.calls.map((c) => c.prompt)).toEqual(['p-low', 'p-in']);
  });

  it('treats an unknown tool as high tier: denied without a HITL channel', async () => {
    const f = fakeRunner();
    const r = await mkPool(new RiskTierGate(['.example.invalid']), undefined, f).submit(task('x', { meta: { tool: 'some_new_tool', target: 'a.example.invalid' } }));
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/no approval channel/);
    expect(f.calls.length).toBe(0);
  });

  it('a high-tier tool waits for a human: approved runs, denied does not', async () => {
    const f = fakeRunner();
    const gate = new RiskTierGate(['.example.invalid']);
    const hitl = new HITLGateManager({ requestTimeoutMs: 0 });
    const pool = mkPool(gate, hitl, f);
    const answer = async (approve: boolean): Promise<void> => {
      for (let i = 0; i < 100 && hitl.getPendingRequests().length === 0; i++) await sleep(20);
      const req = hitl.getPendingRequests()[0];
      if (approve) hitl.approve(req.id, 'tester'); else hitl.deny(req.id, 'no');
    };
    const p1 = pool.submit(task('yes', { meta: { tool: 'sqli_scan', target: 'a.example.invalid' } }));
    await answer(true);
    expect((await p1).outcome).toBe('ok');
    const p2 = pool.submit(task('no', { meta: { tool: 'sqli_scan', target: 'a.example.invalid' } }));
    await answer(false);
    const r2 = await p2;
    expect(r2.outcome).toBe('rejected');
    expect(r2.reason).toMatch(/human approval denied/);
    expect(f.calls.map((c) => c.prompt)).toEqual(['p-yes']);
  }, 15000);

  it('records every spawn in the gate audit log', async () => {
    const gate = new RiskTierGate(['.example.invalid']);
    const pool = mkPool(gate, undefined, fakeRunner());
    await pool.submit(task('a', { meta: { tool: 'dns_lookup' } }));
    await pool.submit(task('b', { meta: { tool: 'port_scan', target: 'h.other.invalid' } }));
    expect(gate.getAuditLog().map((e) => e.outcome)).toEqual(['allowed', 'blocked']);
  });
});
