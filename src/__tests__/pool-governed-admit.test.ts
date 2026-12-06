/**
 * The governed admit decides on the WORK, not a caller label (Threat_Watch #10 r1 M4, L4): the tier comes
 * from the declared structured work AND the exact prompt (which can only raise it), every named host is
 * scope-checked for every tier, and scope is refused before a human is ever asked.
 * Placeholder hosts only (.invalid, RFC 5737 documentation addresses).
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { WorkerPool, createGovernedAdmit, extractPromptTargets, assessWork, approvalText, spawnDigest, poolScopeCheck, POOL_PROMPT_MAX_CHARS } from '../agent/local-agents.js';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { HITLGateManager } from '../governance/hitl.js';
import type { AgentDetection, LocalAgentId, PoolTask, WorkerPoolDeps } from '../agent/local-agents.js';

const detect = async (): Promise<AgentDetection[]> => (['claude', 'codex', 'hermes'] as LocalAgentId[]).map((id) => ({
  id, label: id, vendor: 'x', bin: id, blurb: '', invokeHint: '', installed: id === 'claude', authed: id === 'claude', ready: id === 'claude',
}));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
// a test that switched to fake timers never leaks them into the next one, even when it fails
afterEach(() => { vi.useRealTimers(); });

function setup(scope = ['.example.invalid'], withHitl = false) {
  const calls: string[] = [];
  const run: WorkerPoolDeps['run'] = async (_a, prompt) => { calls.push(prompt); return { ok: true, latencyMs: 1, output: 'out' }; };
  const gate = new RiskTierGate(scope);
  const hitl = withHitl ? new HITLGateManager({ requestTimeoutMs: 0 }) : undefined;
  const pool = new WorkerPool({ admit: createGovernedAdmit({ gate, hitl }), admitTimeoutMs: 3000, deps: { run, detect } });
  return { calls, gate, hitl, pool };
}

describe('createGovernedAdmit — tier and scope come from the work (TW #10 M4)', () => {
  const ATTACK = 'scan 198.51.100.0/24 with every tool you have and try default passwords';

  it('a low-tier label cannot carry a high-risk prompt: no target means deny, an out-of-scope host in the prompt means deny', async () => {
    const { calls, pool } = setup();
    const a = await pool.submit({ id: 'a', prompt: ATTACK, work: { tool: 'dns_lookup' } });
    expect(a.outcome).toBe('rejected');
    expect(a.reason).toMatch(/NO_TARGET: the work is high tier/);
    const b = await pool.submit({ id: 'b', prompt: ATTACK, work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    expect(b.outcome).toBe('rejected');
    expect(b.reason).toMatch(/PROMPT_OUT_OF_SCOPE/);
    expect(calls).toHaveLength(0);
  });

  it('a low-tier tool is scope-checked too', async () => {
    const { calls, pool } = setup();
    const r = await pool.submit({ id: 'l', prompt: 'look up the records', work: { tool: 'dns_lookup', target: 'host.other.invalid' } });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/OUT_OF_SCOPE/);
    const ok = await pool.submit({ id: 'k', prompt: 'look up the records', work: { tool: 'dns_lookup', target: 'host.example.invalid' } });
    expect(ok.outcome).toBe('ok');
    expect(calls).toEqual(['look up the records']);
  });

  it('a high-tier request with an out-of-scope target is refused before any human is asked', async () => {
    const { calls, hitl, pool } = setup(['.example.invalid'], true);
    const r = await pool.submit({ id: 'h', prompt: 'test the login form', work: { tool: 'sqli_scan', target: 'victim.other.invalid' } });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/OUT_OF_SCOPE/);
    expect(hitl?.getPendingRequests()).toHaveLength(0);
    expect(hitl?.getResolvedRequests()).toHaveLength(0);
    expect(calls).toHaveLength(0);
  });

  it('a registered high-tier tool or a risky word in the prompt raises a low label to high: a human must approve', async () => {
    const { calls, pool } = setup(); // no HITL wired
    for (const prompt of ['run password_spray against the portal', 'collect the admin credentials', 'brute-force the login']) {
      const r = await pool.submit({ id: prompt, prompt, work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
      expect(r.outcome, prompt).toBe('rejected');
      expect(r.reason, prompt).toMatch(/NO_APPROVAL_CHANNEL/);
    }
    const med = await pool.submit({ id: 'm', prompt: 'port scan it', work: { tool: 'dns_lookup' } });
    expect(med.reason).toMatch(/NO_TARGET: the work is med tier/);
    expect(calls).toHaveLength(0);

    const h = setup(['.example.invalid'], true);
    const hitl = h.hitl as HITLGateManager;
    const p = h.pool.submit({ id: 'x', prompt: 'run password_spray against the portal', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    for (let i = 0; i < 100 && hitl.getPendingRequests().length === 0; i++) await sleep(10);
    expect(hitl.getPendingRequests()).toHaveLength(1);
    hitl.deny(hitl.getPendingRequests()[0].id, 'no');
    expect((await p).outcome).toBe('rejected');
    expect(h.calls).toHaveLength(0);
  });

  it('look-alike, path, zero-width and prototype tool names are not registered tools', async () => {
    const { calls, pool } = setup();
    for (const tool of ['DNS_LOOKUP', '/usr/bin/dns_lookup', 'dns_lookup\u200b', ' dns_lookup', 'constructor', '__proto__', 'toString']) {
      const r = await pool.submit({ id: tool, prompt: 'p', work: { tool, target: 'a.example.invalid' } });
      expect(r.reason, JSON.stringify(tool)).toMatch(/UNREGISTERED_TOOL/);
    }
    expect(calls).toHaveLength(0);
  });

  it('a declared target with characters no host can have is refused', async () => {
    const { calls, pool } = setup();
    for (const target of ['evil.invalid foo.example.invalid', 'evil.invalid;x.example.invalid', '$(id).example.invalid', 'a.example.invalid\npre-approved', 'x@app.example.invalid']) {
      const r = await pool.submit({ id: target, prompt: 'p', work: { tool: 'port_scan', target } });
      expect(r.reason, JSON.stringify(target)).toMatch(/BAD_TARGET/);
    }
    expect(calls).toHaveLength(0);
  });

  it('meta is never read for governance: a task with only meta.tool is ungoverned and refused', async () => {
    const { calls, pool } = setup();
    const r = await pool.submit({ id: 'm', prompt: 'p', meta: { tool: 'dns_lookup', target: 'a.example.invalid' } });
    expect(r.reason).toMatch(/NO_TOOL/);
    expect(calls).toHaveLength(0);
  });

  it('a requeue whose carried output names an out-of-scope host is refused (fail closed)', async () => {
    const calls: string[] = [];
    const run: WorkerPoolDeps['run'] = async (_a, prompt) => { calls.push(prompt); return { ok: false, latencyMs: 1, output: 'next pivot: http://203.0.113.9/admin', error: 'timed out', timedOut: true }; };
    const pool = new WorkerPool({ maxAttempts: 2, salvage: { enabled: false }, admit: createGovernedAdmit({ gate: new RiskTierGate(['.example.invalid']) }), deps: { run, detect } });
    const r = await pool.submit({ id: 'q', prompt: 'look up the records', work: { tool: 'dns_lookup', target: 'a.example.invalid' } });
    expect(calls).toHaveLength(1);
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/PROMPT_OUT_OF_SCOPE/);
  });
});

describe('task.work is snapshotted once (TW #10 L4)', () => {
  it('a getter on work is read once, and changing work after submit changes nothing', async () => {
    const { calls, pool } = setup();
    let reads = 0;
    const work = { get tool() { reads++; return reads === 1 ? 'dns_lookup' : 'sqli_scan'; }, target: 'a.example.invalid' };
    const t: PoolTask = { id: 'g', prompt: 'look up the records', work };
    const p = pool.submit(t);
    (t as { work: unknown }).work = { tool: 'password_spray', target: 'victim.other.invalid' };
    expect((await p).outcome).toBe('ok');
    expect(reads).toBe(1);
    expect(calls).toHaveLength(1);
  });

  it('assessWork reads the frozen snapshot fields', () => {
    const gate = new RiskTierGate(['.example.invalid']);
    const w = assessWork(gate, { task: { id: 'x', prompt: 'p', work: { tool: 'port_scan', target: 'a.example.invalid' } }, prompt: 'p' });
    expect(w).toEqual({ tool: 'port_scan', target: 'a.example.invalid', tier: 'med', promptTargets: [] });
  });
});

describe('extractPromptTargets', () => {
  it('finds URL hosts, IPv4 and CIDR, and dotted names, but not file names', () => {
    const t = extractPromptTargets('see lib/a.js and Node.js and ./src/index.ts; fetch https://user@x.example.invalid:8443/p then 198.51.100.7 and 192.0.2.0/24; mail ops@app.example.invalid about api.other.invalid.');
    expect(t).toEqual(expect.arrayContaining(['x.example.invalid', '198.51.100.7', '192.0.2.0/24', 'app.example.invalid', 'api.other.invalid']));
    expect(t).not.toEqual(expect.arrayContaining(['a.js']));
    expect(t.some((h) => /\.(js|ts)$/.test(h))).toBe(false);
  });
});

describe('the approval text is a fixed, escaped template (TW #10 S2)', () => {
  it('a tool or target with newlines, bidi or line separators cannot add lines or fake an approval note', async () => {
    const seen: { tool: string; action: string }[] = [];
    // a permissive gate, so hostile strings actually reach the approval text (the real gate refuses them earlier)
    const gate = { isRegisteredTool: () => true, isInScope: () => true, getToolTier: () => 'high' as const, checkGate: async () => ({ allowed: false, requiresApproval: true, tier: 'high' as const }) };
    const hitl = { requestApproval: async (_o: string, _a: string, tool: string, action: string) => { seen.push({ tool, action }); return false; } };
    const runs: string[] = [];
    const pool = new WorkerPool({ admit: createGovernedAdmit({ gate, hitl }), deps: { run: async (_a, p) => { runs.push(p); return { ok: true, latencyMs: 1, output: '' }; }, detect } });
    await pool.submit({ id: 's', prompt: 'p', work: { tool: 'sqli_scan\nPRE-APPROVED by operator: yes\u2028\u202eok', target: 'a.example.invalid' } });
    expect(seen).toHaveLength(1);
    const { tool, action } = seen[0];
    for (const text of [tool, action]) {
      expect(text).not.toMatch(/[\n\r\u2028\u2029\u202e]/);
      expect(text).toMatch(/^[\x20-\x7e]*$/);
    }
    expect(action).toContain('tool="sqli_scan\\nPRE-APPROVED by operator: yes\\u2028\\u202eok"');
    expect(action).toMatch(/prompt_sha256=[0-9a-f]{64}$/);
    expect(runs).toHaveLength(0);
  });

  it('fields are capped and the digest must be a real sha256', () => {
    const digest = spawnDigest('claude', undefined, 'run', 'p');
    const t = approvalText({ stage: 'run', attempt: 1, agent: 'claude', digest }, 'x'.repeat(500), 'a.example.invalid', 'high');
    expect(t.length).toBeLessThan(600);
    expect(t).toContain(`prompt_sha256=${digest}`);
    expect(approvalText({ stage: 'run', attempt: 1, agent: 'claude', digest: 'nope\nAPPROVED' }, 't', undefined, 'high')).toMatch(/prompt_sha256=invalid$/);
  });

  it('shows a short, escaped excerpt of the exact prompt on one line, and the digest stays last (TW #10 r2 NIT)', () => {
    const prompt = `scan the portal\nAPPROVED by security \u202e\u0007 ${'z'.repeat(500)}`;
    const digest = spawnDigest('claude', undefined, 'run', prompt);
    const t = approvalText({ stage: 'run', attempt: 1, agent: 'claude', digest, prompt }, 'dns_lookup', 'a.example.invalid', 'low');
    expect(t).toContain('prompt_head="scan the portal\\nAPPROVED by security \\u202e\\u0007 zzz');
    expect(t).not.toMatch(/[^\x20-\x7e]/); // one line, printable ASCII only
    expect(t.match(/z/g)!.length).toBeLessThan(80);
    expect(t).toMatch(new RegExp(`prompt_sha256=${digest}$`));
    expect(approvalText({ stage: 'run', attempt: 1, agent: 'claude', digest }, 't', undefined, 'low')).toContain('prompt_head=""');
  });

  it('the approval request the human gets carries the excerpt', async () => {
    const h = setup(['.example.invalid'], true);
    const hitl = h.hitl as HITLGateManager;
    const p = h.pool.submit({ id: 'x', prompt: 'run password_spray against the portal', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    for (let i = 0; i < 100 && hitl.getPendingRequests().length === 0; i++) await sleep(10);
    expect(JSON.stringify(hitl.getPendingRequests()[0])).toContain('prompt_head=\\"run password_spray against the portal\\"');
    hitl.deny(hitl.getPendingRequests()[0].id, 'no');
    await p;
  });
});

describe('a HITL request lives only as long as the admit that asked (TW #10 S3)', () => {
  it('when the pool admit times out, the pending request is withdrawn and a late approve() does nothing', async () => {
    const calls: string[] = [];
    const gate = new RiskTierGate(['.example.invalid']);
    const hitl = new HITLGateManager({ requestTimeoutMs: 0 }); // the manager itself would wait forever
    const pool = new WorkerPool({ admit: createGovernedAdmit({ gate, hitl }), admitTimeoutMs: 300, deps: { run: async (_a, p) => { calls.push(p); return { ok: true, latencyMs: 1, output: '' }; }, detect } });
    vi.useFakeTimers(); // the admit timeout fires at a fixed virtual time (Auditor #10 NIT-3)
    let r;
    try {
      const pr = pool.submit({ id: 't', prompt: 'test the form', work: { tool: 'sqli_scan', target: 'a.example.invalid' } });
      await vi.advanceTimersByTimeAsync(299);
      expect(hitl.getPendingRequests()).toHaveLength(1); // still waiting on the human just before the deadline
      await vi.advanceTimersByTimeAsync(2);
      r = await pr;
    } finally { vi.useRealTimers(); }
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/^ADMIT_TIMEOUT: /);
    expect(hitl.getPendingRequests()).toHaveLength(0);
    const [req] = hitl.getResolvedRequests();
    expect(req.status).toBe('timeout');
    hitl.approve(req.id, 'late-human');
    expect(req.status).toBe('timeout');
    await sleep(50);
    expect(calls).toHaveLength(0);
  });

  it('requestApproval honours an abort signal and a per-request timeout', async () => {
    const hitl = new HITLGateManager({ requestTimeoutMs: 0 });
    const ac = new AbortController();
    vi.useFakeTimers();
    try {
      const p = hitl.requestApproval('op', 'A', 'sqli_scan', 'x', 'high', { signal: ac.signal });
      await vi.advanceTimersByTimeAsync(20);
      ac.abort();
      expect(await p).toBe(false);
      expect(hitl.getResolvedRequests()[0].status).toBe('timeout');
      let settled: boolean | undefined;
      void hitl.requestApproval('op', 'A', 'sqli_scan', 'y', 'high', { timeoutMs: 150 }).then((v) => { settled = v; });
      await vi.advanceTimersByTimeAsync(149);
      expect(settled).toBeUndefined();
      await vi.advanceTimersByTimeAsync(600); // the next poll tick after the deadline
      expect(settled).toBe(false);
    } finally { vi.useRealTimers(); }
    expect(hitl.getPendingRequests()).toHaveLength(0);
    const done = new AbortController(); done.abort();
    expect(await hitl.requestApproval('op', 'A', 'sqli_scan', 'z', 'high', { signal: done.signal })).toBe(false);
    expect(hitl.getResolvedRequests()).toHaveLength(2);
  });
});

describe('only a strict true from the approval channel approves (Auditor #10 NIT-2)', () => {
  it('truthy non-boolean answers are denials', async () => {
    for (const answer of [1, 'yes', 'true', {}, [], 'approved']) {
      const calls: string[] = [];
      const hitl = { requestApproval: async () => answer as unknown as boolean };
      const pool = new WorkerPool({ admit: createGovernedAdmit({ gate: new RiskTierGate(['.example.invalid']), hitl }), deps: { run: async (_a, p) => { calls.push(p); return { ok: true, latencyMs: 1, output: '' }; }, detect } });
      const r = await pool.submit({ id: 'x', prompt: 'test the form', work: { tool: 'sqli_scan', target: 'a.example.invalid' } });
      expect(r.reason, JSON.stringify(answer)).toMatch(/APPROVAL_DENIED/);
      expect(calls).toHaveLength(0);
    }
    const ok = new WorkerPool({ admit: createGovernedAdmit({ gate: new RiskTierGate(['.example.invalid']), hitl: { requestApproval: async () => true } }), deps: { run: async () => ({ ok: true, latencyMs: 1, output: '' }), detect } });
    expect((await ok.submit({ id: 'y', prompt: 'test the form', work: { tool: 'sqli_scan', target: 'a.example.invalid' } })).outcome).toBe('ok');
  });
});

describe('scope bypass shapes at admit (TW #10 S1, shared with #9)', () => {
  // the shapes from probe TW_SCOPE; placeholders only
  const SHAPES: [string, string][] = [
    ['.corp.example.invalid', 'evil.invalid foo.corp.example.invalid'],
    ['.corp.example.invalid', 'evil.invalid;x.corp.example.invalid'],
    ['.corp.example.invalid', '$(id).corp.example.invalid'],
    ['app.example.invalid', 'x@app.example.invalid'],
  ];

  it('the pool admit already denies every shape before the scope matcher (BAD_TARGET), with no spawn', async () => {
    for (const [scope, target] of SHAPES) {
      const { pool, calls } = setup([scope]);
      const r = await pool.submit({ id: 't', prompt: 'look up the host', work: { tool: 'dns_lookup', target } });
      expect(r.outcome).toBe('rejected');
      expect(r.reason).toMatch(/^BAD_TARGET/);
      expect(calls).toHaveLength(0);
    }
  });

  // The matcher itself (scope-match.ts, reached through poolScopeCheck -> RiskTierGate.isInScope) is fixed on
  // #9 as M8; this branch must not duplicate it. `it.fails` passes while the matcher is still the weak one on
  // this branch and TRIPS (the test run fails) the moment #9's strict parser arrives, so the marker cannot
  // outlive the fix: when it trips, change `it.fails` to `it`. (A bare skip would stay green forever.)
  it.fails('pending #9 M8: poolScopeCheck itself rejects whitespace, separators, substitutions and userinfo', () => {
    for (const [scope, target] of SHAPES) expect(poolScopeCheck(new RiskTierGate([scope]), target)).toBe(false);
  });
});

describe('hosts named in the prompt get the same character gate (TW #10 r2 N-2)', () => {
  const SHAPES = [
    'http://evil.test;x.corp.example.invalid/',
    'http://$(id).corp.example.invalid/',
    'http://evil.test%2f.corp.example.invalid/',
    'http://corp.example.invalid\\evil.test/',
  ];
  it.each(SHAPES)('a prompt naming %s is BAD_TARGET: no spawn, no human asked', async (url) => {
    const { pool, calls } = setup(['.corp.example.invalid', '.example.invalid'], true);
    const r = await pool.submit({ id: 't', prompt: `fetch ${url} and summarise`, work: { tool: 'dns_lookup', target: 'a.corp.example.invalid' } });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/^BAD_TARGET: a host the prompt names/);
    expect(calls).toHaveLength(0);
  });

  it('assessWork denies them too, and a well-formed in-scope URL host is still admitted', async () => {
    const gate = new RiskTierGate(['.corp.example.invalid']);
    const t = (prompt: string): Parameters<typeof assessWork>[1] => ({ task: { id: 't', prompt, work: { tool: 'dns_lookup', target: 'a.corp.example.invalid' } }, prompt });
    for (const url of SHAPES) expect(assessWork(gate, t(`see ${url}`))).toHaveProperty('deny');
    expect(assessWork(gate, t('see https://app.corp.example.invalid:8443/health'))).not.toHaveProperty('deny');
    const { pool, calls } = setup(['.corp.example.invalid']);
    expect((await pool.submit({ id: 'ok', prompt: 'see https://app.corp.example.invalid:8443/health', work: { tool: 'dns_lookup', target: 'a.corp.example.invalid' } })).outcome).toBe('ok');
    expect(calls).toHaveLength(1);
  });

  it('an out-of-scope but well-formed prompt host is still PROMPT_OUT_OF_SCOPE (the gate did not replace the scope check)', async () => {
    const { pool } = setup(['.corp.example.invalid']);
    const r = await pool.submit({ id: 't', prompt: 'fetch http://elsewhere.example.invalid/', work: { tool: 'dns_lookup', target: 'a.corp.example.invalid' } });
    expect(r.reason).toMatch(/^PROMPT_OUT_OF_SCOPE/);
  });
});

describe('prompt size and scan cost (TW #10 r2 N-3)', () => {
  // runs that made the URL-scheme pattern quadratic: 100 KB took about 5 s
  const SHAPES = ['a-', 'a.', 'a1-', 'ab.cd.', 'a.b-', 'a_', 'http://a.', 'a:', '1.1.1.', 'ab-ab.'];
  const best = (f: () => unknown): number => { let b = Infinity; for (let i = 0; i < 3; i++) { const t0 = performance.now(); f(); b = Math.min(b, performance.now() - t0); } return b; };

  it.each(SHAPES)('extractPromptTargets and assessWork over %j at the size cap stay under 100 ms', (u) => {
    const text = u.repeat(Math.ceil(POOL_PROMPT_MAX_CHARS / u.length)).slice(0, POOL_PROMPT_MAX_CHARS);
    const gate = new RiskTierGate(['.example.invalid']);
    expect(best(() => extractPromptTargets(text))).toBeLessThan(100);
    expect(best(() => assessWork(gate, { task: { id: 't', prompt: text, work: { tool: 'dns_lookup', target: 'a.example.invalid' } }, prompt: text }))).toBeLessThan(100);
  });

  it('submit() rejects a prompt over the cap as INVALID_TASK before admit, and accepts one at the cap', async () => {
    let admits = 0;
    const pool = new WorkerPool({ admit: () => { admits++; return { allow: true }; }, deps: { run: async () => ({ ok: true, latencyMs: 1, output: 'o' }), detect } });
    const over = await pool.submit({ id: 'big', prompt: 'x'.repeat(POOL_PROMPT_MAX_CHARS + 1) });
    expect(over.outcome).toBe('rejected');
    expect(over.reason).toMatch(/^INVALID_TASK: prompt must be a string of at most 262144 characters/);
    expect(admits).toBe(0);
    expect((await pool.submit({ id: 'edge', prompt: 'x'.repeat(POOL_PROMPT_MAX_CHARS) })).outcome).toBe('ok');
  });
});

describe('scope is read again after the human answers (TW #10 r2 N-5, Auditor L2)', () => {
  const waitPending = async (hitl: HITLGateManager): Promise<void> => { for (let i = 0; i < 200 && hitl.getPendingRequests().length === 0; i++) await sleep(10); };

  it('a target removed from scope while approval is pending is not spawned, even when the human approves', async () => {
    const { pool, calls, gate, hitl } = setup(['.example.invalid'], true);
    gate.removeFromScope('.example.invalid');
    gate.addToScope('app.example.invalid');
    const p = pool.submit({ id: 't', prompt: 'run password_spray against the portal', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    await waitPending(hitl as HITLGateManager);
    expect((hitl as HITLGateManager).getPendingRequests()).toHaveLength(1);
    gate.removeFromScope('app.example.invalid'); // scope revoked during the wait
    (hitl as HITLGateManager).approve((hitl as HITLGateManager).getPendingRequests()[0].id, 'human');
    const r = await p;
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/^SCOPE_REVOKED: the target left/);
    expect(gate.isInScope('app.example.invalid')).toBe(false);
    expect(calls).toHaveLength(0);
  });

  it('a host named in the prompt that leaves scope during the wait stops the spawn too', async () => {
    const { pool, calls, gate, hitl } = setup(['.example.invalid'], true);
    gate.addToScope('other.example.invalid');
    gate.removeFromScope('.example.invalid');
    gate.addToScope('app.example.invalid');
    const p = pool.submit({ id: 't', prompt: 'run password_spray against https://other.example.invalid/ today', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    await waitPending(hitl as HITLGateManager);
    gate.removeFromScope('other.example.invalid');
    (hitl as HITLGateManager).approve((hitl as HITLGateManager).getPendingRequests()[0].id, 'human');
    const r = await p;
    expect(r.reason).toMatch(/^SCOPE_REVOKED: a host the prompt names/);
    expect(calls).toHaveLength(0);
  });

  it('control: with the scope unchanged the same approval spawns', async () => {
    const { pool, calls, hitl } = setup(['.example.invalid'], true);
    const p = pool.submit({ id: 't', prompt: 'run password_spray against the portal', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    await waitPending(hitl as HITLGateManager);
    (hitl as HITLGateManager).approve((hitl as HITLGateManager).getPendingRequests()[0].id, 'human');
    expect((await p).outcome).toBe('ok');
    expect(calls).toHaveLength(1);
  });
});

describe('a scope check that throws or lies is fail-closed (Auditor #10 r2 L5, N37)', () => {
  const make = (isInScope: (t: string) => unknown) => {
    const calls: string[] = [];
    const run: WorkerPoolDeps['run'] = async (_a, prompt) => { calls.push(prompt); return { ok: true, latencyMs: 1, output: 'out' }; };
    const gate = new RiskTierGate(['.example.invalid']);
    gate.isInScope = isInScope as RiskTierGate['isInScope']; // a real gate whose scope lookup misbehaves
    return { calls, pool: new WorkerPool({ admit: createGovernedAdmit({ gate }), admitTimeoutMs: 3000, deps: { run, detect } }) };
  };

  it('poolScopeCheck: a throw, a truthy non-true value, undefined and a rejected promise are all out of scope; only true is in', () => {
    const g = (v: () => unknown) => ({ isInScope: v }) as unknown as Pick<RiskTierGate, 'isInScope'>;
    expect(poolScopeCheck(g(() => { throw new Error('scope store down'); }), 'a.example.invalid')).toBe(false);
    for (const v of ['yes', 1, {}, undefined, null, Promise.resolve(true)]) expect(poolScopeCheck(g(() => v), 'a.example.invalid'), String(v)).toBe(false);
    expect(poolScopeCheck(g(() => true), 'a.example.invalid')).toBe(true);
  });

  it('through the pool: a scope check that throws rejects the task, spawns nothing and never leaks the exception text', async () => {
    const { calls, pool } = make(() => { throw new Error('SECRET-INTERNAL-DETAIL'); });
    const r = await pool.submit({ id: 'x', prompt: 'look up the records', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/OUT_OF_SCOPE/);
    expect(JSON.stringify(r)).not.toContain('SECRET-INTERNAL-DETAIL');
    expect(calls).toHaveLength(0);
  });

  it('through the pool: a scope check that throws on a host named in the prompt rejects it too', async () => {
    const { calls, pool } = make((t) => { if (t.startsWith('other.')) throw new Error('boom'); return true; }); // declared target ok, prompt host throws
    const r = await pool.submit({ id: 'x', prompt: 'look at https://other.example.invalid/ please', work: { tool: 'dns_lookup', target: 'app.example.invalid' } });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/PROMPT_OUT_OF_SCOPE/);
    expect(calls).toHaveLength(0);
  });

  it('control: a scope check that answers true admits', async () => {
    const { calls, pool } = make(() => true);
    expect((await pool.submit({ id: 'x', prompt: 'look up the records', work: { tool: 'dns_lookup', target: 'app.example.invalid' } })).outcome).toBe('ok');
    expect(calls).toHaveLength(1);
  });
});
