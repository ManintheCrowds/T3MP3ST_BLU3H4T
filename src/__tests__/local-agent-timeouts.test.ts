/**
 * runLocalAgent timeout metadata + scrubNotes — the raw material the worker pool's salvage step uses.
 * Uses a fake `claude` executable on PATH (a shell script), so no real agent CLI or quota is touched.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { runLocalAgent, scrubNotes, getAgentSchedule } from '../agent/local-agents.js';

const posix = process.platform !== 'win32';

describe('scrubNotes', () => {
  it('redacts bearer tokens, prefixed keys and key=value secrets', () => {
    const out = scrubNotes('Authorization: Bearer abcdef1234567890 and sk-PLACEHOLDER0000000000 and api_key=PLACEHOLDER and password: hunter2');
    expect(out).not.toContain('abcdef1234567890');
    expect(out).not.toContain('sk-PLACEHOLDER0000000000');
    expect(out).not.toContain('hunter2');
    expect(out).toContain('[redacted]');
  });

  it('keeps only the tail, bounded by maxChars', () => {
    const out = scrubNotes('A'.repeat(5000) + 'TAIL', 100);
    expect(out.length).toBe(100);
    expect(out.endsWith('TAIL')).toBe(true);
  });

  it('tolerates empty / undefined-ish input', () => {
    expect(scrubNotes('')).toBe('');
    expect(scrubNotes(undefined as unknown as string)).toBe('');
  });
});

describe('getAgentSchedule', () => {
  it('exposes priority + maxRunning for known agents and undefined otherwise', () => {
    const c = getAgentSchedule('claude');
    expect(c).toBeDefined();
    expect(c?.maxRunning).toBeGreaterThanOrEqual(1);
    expect(c?.priority ?? 0).toBeGreaterThan(getAgentSchedule('hermes')?.priority ?? 99);
    expect(getAgentSchedule('nope')).toBeUndefined();
  });
});

describe.skipIf(!posix)('runLocalAgent — timeout keeps partial output and notes', () => {
  let dir: string;
  const savedPath = process.env.PATH;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 't3mp3st-fake-agent-'));
    const bin = join(dir, 'claude');
    // prints partial output + a note on stderr, then hangs (exec so SIGKILL reaches the sleeper)
    // the mode rides in the prompt (read from stdin): the child env is an allow-list, so a FAKE_MODE variable would not reach it
    writeFileSync(bin, '#!/bin/sh\nin="$* $(cat)"\ncase "$in" in *mode-ok*) echo done-output; exit 0 ;; esac\necho partial-finding-line\necho "progress note api_key=PLACEHOLDER" >&2\nexec sleep 30\n');
    chmodSync(bin, 0o755);
    process.env.PATH = `${dir}:${savedPath}`;
  });
  afterAll(() => {
    process.env.PATH = savedPath;
    rmSync(dir, { recursive: true, force: true });
  });

  it('flags timedOut and returns the partial stdout and a scrubbed stderr tail', async () => {
    const r = await runLocalAgent('claude', 'x', { timeoutMs: 600 });
    expect(r.ok).toBe(false);
    expect(r.timedOut).toBe(true);
    expect(r.output).toContain('partial-finding-line');
    expect(r.notes).toContain('progress note');
    expect(r.notes).not.toContain('PLACEHOLDER');
    expect(r.error).toMatch(/timed out/);
  });

  it('does not flag timedOut on a normal completion', async () => {
    const r = await runLocalAgent('claude', 'mode-ok', { timeoutMs: 5000 });
    expect(r.ok).toBe(true);
    expect(r.timedOut).toBeUndefined();
    expect(r.output).toContain('done-output');
  });
});

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
const waitDead = async (pid: number): Promise<boolean> => { for (let i = 0; i < 50 && alive(pid); i++) await new Promise((r) => setTimeout(r, 20)); return !alive(pid); };

describe.skipIf(!posix)('runLocalAgent — nothing the agent started outlives the call (TW #10 S5, Auditor N2)', () => {
  let dir: string;
  const savedPath = process.env.PATH;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 't3mp3st-fake-tree-'));
    const bin = join(dir, 'claude');
    // NO exec: the shell backgrounds a grandchild that holds stdout, then waits. Only a process-group kill ends it.
    writeFileSync(bin, `#!/bin/sh
in="$(cat)"
case "$in" in
  *exit-normally*) sleep 30 >/dev/null 2>&1 & echo $! > "${dir}/pid-normal"; echo finished; exit 0 ;;
esac
sleep 30 & echo $! > "${dir}/pid-hang"
echo partial-before-hang
wait
`);
    chmodSync(bin, 0o755);
    process.env.PATH = `${dir}:${savedPath}`;
  });
  afterAll(() => {
    process.env.PATH = savedPath;
    rmSync(dir, { recursive: true, force: true });
  });

  it('a timeout kills the backgrounded grandchild and resolves on time', async () => {
    const t0 = Date.now();
    const r = await runLocalAgent('claude', 'hang please', { timeoutMs: 500 });
    expect(Date.now() - t0).toBeLessThan(3000);
    expect(r.timedOut).toBe(true);
    expect(r.output).toContain('partial-before-hang');
    const pid = Number(readFileSync(join(dir, 'pid-hang'), 'utf8'));
    expect(pid).toBeGreaterThan(0);
    expect(await waitDead(pid)).toBe(true);
  });

  it('a normal exit also reaps a grandchild the agent left behind', async () => {
    const r = await runLocalAgent('claude', 'exit-normally', { timeoutMs: 5000 });
    expect(r.ok).toBe(true);
    const pid = Number(readFileSync(join(dir, 'pid-normal'), 'utf8'));
    expect(await waitDead(pid)).toBe(true);
  });
});
