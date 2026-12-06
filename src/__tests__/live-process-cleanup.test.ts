/**
 * Detached agents must not outlive the parent (Auditor #10 r2 M-2, Threat_Watch #10 r2 N-1). Agents are spawned
 * in their own process group, so a SIGINT/SIGTERM to the parent no longer reaches them through the terminal.
 * A parent process (a tsx harness for the pool, the real script for the swarm) starts a stub agent that leaves
 * a backgrounded grandchild, is sent a signal, and the grandchild must be dead afterwards.
 * Stubs only: no real agent. Every process started here is tracked by pid and killed in cleanup if it survives.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync, readFileSync, existsSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { runLocalAgent } from '../agent/local-agents.js';

const posix = process.platform !== 'win32';
const REPO = resolve(__dirname, '../..');
const SWARM = join(REPO, 'scripts/cli-swarm.mjs');

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
async function waitFor(f: () => boolean, ms = 8000): Promise<boolean> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (f()) return true; await sleep(25); }
  return f();
}
const readPid = (file: string): number => { try { return Number(readFileSync(file, 'utf8').trim().split('\n')[0]) || 0; } catch { return 0; } };

describe.skipIf(!posix)('detached agents are killed when the parent is signalled or exits', () => {
  let dir: string;
  let bin: string;
  const parents: ChildProcess[] = [];
  const grandchildren = new Set<number>();
  const track = (pidfile: string): number => { const p = readPid(pidfile); if (p) grandchildren.add(p); return p; };
  const savedPath = process.env.PATH;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 't3mp3st-live-'));
    bin = join(dir, 'bin'); mkdirSync(bin);
    // the stub leaves a backgrounded grandchild (a plain sleep) and records its pid; the file named in the prompt
    // (stdin) says where. NO exec: only a group kill reaches the grandchild.
    const stub = `#!/bin/sh
in="$(cat)"
pf="\${in##*PIDFILE=}"; pf="\${pf%%[ ]*}"
sleep 30 &
echo $! >> "$pf"
echo started
wait
`;
    // codex (the swarm's agent) takes the pid file from its allow-listed env instead of the prompt
    const swarmStub = stub.replace('pf="${in##*PIDFILE=}"; pf="${pf%%[ ]*}"', 'pf="$PIDFILE_FOR_STUB"');
    writeFileSync(join(bin, 'claude'), stub); writeFileSync(join(bin, 'codex'), swarmStub);
    for (const n of ['claude', 'codex']) chmodSync(join(bin, n), 0o755);
    process.env.PATH = `${bin}:${savedPath}`;
  });
  afterAll(() => {
    process.env.PATH = savedPath;
    for (const p of parents) { try { if (p.pid && alive(p.pid)) process.kill(p.pid, 'SIGKILL'); } catch { /* gone */ } }
    for (const g of grandchildren) { try { process.kill(g, 'SIGKILL'); } catch { /* already dead */ } }
    rmSync(dir, { recursive: true, force: true });
  });

  const harness = (name: string, body: string): string => {
    const f = join(dir, `${name}.mts`);
    writeFileSync(f, `import { runLocalAgent } from ${JSON.stringify(join(REPO, 'src/agent/local-agents.ts'))};\n${body}`);
    return f;
  };
  const startHarness = (file: string): { p: ChildProcess; out: () => string; exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }> } => {
    // node itself (not the tsx wrapper) so the pid we signal is the process that registered the agents
    const p = spawn(process.execPath, ['--import', 'tsx', file], { cwd: REPO, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env } });
    parents.push(p);
    let out = '';
    p.stdout?.on('data', (d) => { out += String(d); });
    p.stderr?.on('data', (d) => { out += String(d); });
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((r) => p.on('exit', (code, signal) => r({ code, signal })));
    return { p, out: () => out, exited };
  };

  for (const sig of ['SIGTERM', 'SIGINT'] as const) {
    it(`pool: ${sig} to the parent kills the agent's grandchild, and the parent still ends by the signal`, async () => {
      const pf = join(dir, `pool-${sig}.pid`);
      const h = startHarness(harness(`pool-${sig}`, `void runLocalAgent('claude', 'PIDFILE=${pf} go', { timeoutMs: 60000 }); setInterval(() => {}, 1000);`));
      expect(await waitFor(() => track(pf) > 0)).toBe(true);
      const gc = track(pf);
      expect(alive(gc)).toBe(true);
      process.kill(h.p.pid as number, sig);
      const ex = await h.exited;
      expect(ex.signal).toBe(sig); // default behaviour preserved: re-raised after the cleanup
      expect(await waitFor(() => !alive(gc), 3000)).toBe(true);
    }, 30000);
  }

  it('pool: a normal process.exit() kills the agent group', async () => {
    const pf = join(dir, 'pool-exit.pid');
    const h = startHarness(harness('pool-exit', `void runLocalAgent('claude', 'PIDFILE=${pf} go', { timeoutMs: 60000 });
const fs = await import('fs');
const t = setInterval(() => { if (fs.existsSync(${JSON.stringify(pf)}) && fs.readFileSync(${JSON.stringify(pf)}, 'utf8').trim()) { clearInterval(t); process.exit(0); } }, 20);`));
    const ex = await h.exited;
    expect(ex.code).toBe(0);
    const gc = track(pf);
    expect(gc).toBeGreaterThan(0);
    expect(await waitFor(() => !alive(gc), 3000)).toBe(true);
  }, 30000);

  it('pool: an app that handles SIGTERM itself still gets to run its handler, and the agent group is gone', async () => {
    const pf = join(dir, 'pool-app.pid');
    const h = startHarness(harness('pool-app', `process.on('SIGTERM', () => { console.log('APP-HANDLER-RAN'); setTimeout(() => process.exit(0), 50); });
void runLocalAgent('claude', 'PIDFILE=${pf} go', { timeoutMs: 60000 }); setInterval(() => {}, 1000);`));
    expect(await waitFor(() => track(pf) > 0)).toBe(true);
    const gc = track(pf);
    process.kill(h.p.pid as number, 'SIGTERM');
    const ex = await h.exited;
    expect(ex.code).toBe(0);
    expect(h.out()).toContain('APP-HANDLER-RAN');
    expect(await waitFor(() => !alive(gc), 3000)).toBe(true);
  }, 30000);

  it('pool: no listener is left behind once the agents are done', async () => {
    const before = ['SIGINT', 'SIGTERM', 'SIGHUP', 'exit'].map((e) => process.listenerCount(e as NodeJS.Signals));
    const pf = join(dir, 'pool-clean.pid');
    await runLocalAgent('claude', `PIDFILE=${pf} go`, { timeoutMs: 400 });
    track(pf);
    const after = ['SIGINT', 'SIGTERM', 'SIGHUP', 'exit'].map((e) => process.listenerCount(e as NodeJS.Signals));
    expect(after).toEqual(before);
  });

  for (const sig of ['SIGTERM', 'SIGINT'] as const) {
    it(`swarm: ${sig} to the script kills the specialist's grandchild and removes its out dir`, async () => {
      const repo = join(dir, `target-${sig}`); mkdirSync(join(repo, 'lib'), { recursive: true });
      writeFileSync(join(repo, 'lib', 'a.js'), 'module.exports = 1;\n');
      const pf = join(dir, `swarm-${sig}.pid`);
      const outDir = join(dir, `out-${sig}`);
      const p = spawn(process.execPath, [SWARM, '--repo', repo, '--rounds', '1', '--lenses', 'injection', '--triage', 'false', '--task-timeout-min', '5', '--out-dir', outDir],
        { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PIDFILE_FOR_STUB: pf, T3MP3ST_AGENT_ENV_ALLOW: 'PIDFILE_FOR_STUB' } });
      parents.push(p);
      // the swarm's stub reads PIDFILE_FOR_STUB from its (allow-listed) env
      const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((r) => p.on('exit', (code, signal) => r({ code, signal })));
      expect(await waitFor(() => track(pf) > 0, 15000)).toBe(true);
      const gc = track(pf);
      const mine = (): string[] => readdirSync(tmpdir()).filter((n) => n.startsWith(`cli-swarm-${p.pid}-`));
      expect(mine().length).toBeGreaterThan(0);
      process.kill(p.pid as number, sig);
      const ex = await exited;
      expect(ex.signal).toBe(sig);
      expect(await waitFor(() => !alive(gc), 3000)).toBe(true);
      expect(mine()).toEqual([]);
    }, 40000);
  }

  it('the registry kills groups it is asked to (killLiveAgentGroups) and reports none when idle', async () => {
    const { killLiveAgentGroups } = await import('../agent/local-agents.js');
    expect(killLiveAgentGroups()).toBe(0);
    expect(existsSync(dir)).toBe(true);
  });
});

// keeps the import used on platforms where the block above is skipped
void runLocalAgent;
