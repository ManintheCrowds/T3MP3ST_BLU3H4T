/**
 * An agent that exits normally while a backgrounded grandchild still holds its stdout is a finished call, not a
 * timeout (TW #10 r2 NIT): the exit ends the call after a short grace and the process group is reaped.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { runLocalAgent, localAgentChat } from '../agent/local-agents.js';

const posix = process.platform !== 'win32';
const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };

describe.skipIf(!posix)('exit with a grandchild holding stdout (TW #10 r2 NIT)', () => {
  let root: string; let pidfile: string;
  const saved: Record<string, string | undefined> = {};
  const touched = ['PATH', 'T3MP3ST_AGENT_ENV_ALLOW', 'EXITGRACE_PIDFILE'];
  beforeAll(() => {
    for (const k of touched) saved[k] = process.env[k];
    root = mkdtempSync(join(tmpdir(), 't3mp3st-exitgrace-'));
    pidfile = join(root, 'pids');
    writeFileSync(join(root, 'claude'), `#!/bin/sh
cat > /dev/null
sleep 30 &
echo $! >> "$EXITGRACE_PIDFILE"
echo '["done"]'
exit 0
`);
    chmodSync(join(root, 'claude'), 0o755);
    process.env.PATH = `${root}:${saved.PATH}`;
    process.env.T3MP3ST_AGENT_ENV_ALLOW = 'EXITGRACE_PIDFILE';
    process.env.EXITGRACE_PIDFILE = pidfile;
  });
  afterAll(() => {
    for (const k of touched) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    rmSync(root, { recursive: true, force: true });
  });
  const reaped = async (): Promise<void> => {
    const pids = existsSync(pidfile) ? readFileSync(pidfile, 'utf8').split('\n').filter(Boolean).map(Number) : [];
    expect(pids.length).toBeGreaterThan(0);
    // SIGKILL is delivered at once, but the process table entry can take a moment to go
    for (let i = 0; i < 50 && pids.some(alive); i++) await new Promise((r) => setTimeout(r, 20));
    for (const pid of pids) expect(alive(pid), `grandchild ${pid}`).toBe(false);
    rmSync(pidfile, { force: true });
  };

  it('runLocalAgent returns the success after the grace period, not after the 20 s timeout, and reaps the grandchild', async () => {
    const t0 = Date.now();
    const r = await runLocalAgent('claude', 'hello', { timeoutMs: 20000 });
    expect(r.ok).toBe(true);
    expect(r.timedOut).toBeUndefined();
    expect(r.output).toBe('["done"]');
    expect(Date.now() - t0).toBeLessThan(8000);
    await reaped();
  });

  it('localAgentChat resolves with the reply, not a timeout, and reaps the grandchild', async () => {
    const t0 = Date.now();
    const reply = await localAgentChat('claude', 'hello', { timeoutMs: 20000 });
    expect(reply).toBe('["done"]');
    expect(Date.now() - t0).toBeLessThan(8000);
    await reaped();
  });
});
