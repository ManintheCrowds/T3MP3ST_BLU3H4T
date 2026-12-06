/**
 * Every agent spawn runs least-privilege (Threat_Watch #10 r1 M3): an allow-listed env (no GITHUB_TOKEN,
 * AWS or provider keys), a private scratch cwd, and explicit sandbox / tool flags per agent. Fake
 * `claude`, `codex` and `hermes` scripts on PATH record their cwd, argv and env; no real CLI is touched.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readdirSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { WorkerPool, runLocalAgent, localAgentChat, childEnv, leastPrivilegeFlags } from '../agent/local-agents.js';
import type { AgentDetection, LocalAgentId } from '../agent/local-agents.js';

const posix = process.platform !== 'win32';
const SECRETS = { GITHUB_TOKEN: 'PLACEHOLDER-gh-token', AWS_SECRET_ACCESS_KEY: 'PLACEHOLDER-aws-secret', OPENAI_API_KEY: 'PLACEHOLDER-openai-key' };

interface Dump { cwd: string; argv: string[]; env: Record<string, string> }

describe.skipIf(!posix)('agent spawns: env allow-list, scratch cwd, least-privilege flags (TW #10 M3)', () => {
  let bin: string;
  let dumps: string;
  const saved: Record<string, string | undefined> = {};
  const touched = ['PATH', 'T3MP3ST_HERMES_YOLO', 'T3MP3ST_AGENT_ENV_ALLOW', 'FAKE_EXTRA', ...Object.keys(SECRETS)];

  const readDumps = (): Dump[] => readdirSync(dumps).sort().map((d) => {
    const p = join(dumps, d);
    const env: Record<string, string> = {};
    for (const line of readFileSync(join(p, 'env'), 'utf8').split('\n')) { const i = line.indexOf('='); if (i > 0) env[line.slice(0, i)] = line.slice(i + 1); }
    return { cwd: readFileSync(join(p, 'cwd'), 'utf8').trim(), argv: readFileSync(join(p, 'argv'), 'utf8').split('\n').slice(0, -1), env };
  });
  const only = (): Dump => { const d = readDumps(); expect(d).toHaveLength(1); return d[0]; };
  const expectContained = (d: Dump): void => {
    for (const k of Object.keys(SECRETS)) expect(d.env[k], k).toBeUndefined();
    expect(JSON.stringify(d.env)).not.toContain('PLACEHOLDER-');
    expect(d.env.PATH).toBeTruthy();
    expect(d.env.HOME).toBeTruthy();
    expect(d.cwd).not.toBe(process.cwd());
    expect(d.cwd).toContain('t3mp3st-agent-');
    expect(existsSync(d.cwd), 'scratch cwd removed after the run').toBe(false);
  };

  beforeAll(() => {
    for (const k of touched) saved[k] = process.env[k];
    bin = mkdtempSync(join(tmpdir(), 't3mp3st-fakebin-'));
    dumps = mkdtempSync(join(tmpdir(), 't3mp3st-dumps-'));
    for (const name of ['claude', 'codex', 'hermes']) {
      const p = join(bin, name);
      writeFileSync(p, `#!/bin/sh
d="${dumps}/$(date +%s%N).$$"; mkdir -p "$d"; pwd -P > "$d/cwd"; : > "$d/argv"
for a in "$@"; do printf '%s\\n' "$a" >> "$d/argv"; done
env > "$d/env"
case "$*" in *HANG-NOW*) echo partial-line; exec sleep 30 ;; esac
echo '["fine"]'
`);
      chmodSync(p, 0o755);
    }
    process.env.PATH = `${bin}:${saved.PATH}`;
    Object.assign(process.env, SECRETS);
  });
  afterAll(() => {
    for (const k of touched) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    rmSync(bin, { recursive: true, force: true });
    rmSync(dumps, { recursive: true, force: true });
  });
  beforeEach(() => {
    for (const d of readdirSync(dumps)) rmSync(join(dumps, d), { recursive: true, force: true });
    delete process.env.T3MP3ST_HERMES_YOLO;
    delete process.env.T3MP3ST_AGENT_ENV_ALLOW;
  });

  it('childEnv drops GITHUB_TOKEN, AWS and provider keys and keeps PATH and HOME', () => {
    const env = childEnv();
    for (const k of Object.keys(SECRETS)) expect(env[k]).toBeUndefined();
    expect(env.PATH).toContain(bin);
    expect(env.HOME).toBeTruthy();
  });

  it('an operator may allow an extra variable name, but never a provider key', () => {
    process.env.FAKE_EXTRA = 'kept';
    process.env.T3MP3ST_AGENT_ENV_ALLOW = 'FAKE_EXTRA, OPENAI_API_KEY, bad name';
    const env = childEnv();
    expect(env.FAKE_EXTRA).toBe('kept');
    expect(env.OPENAI_API_KEY).toBeUndefined();
  });

  it('claude one-shot: contained, and shell/edit/network tools are disallowed', async () => {
    const r = await runLocalAgent('claude', 'hello', { timeoutMs: 5000 });
    expect(r.ok).toBe(true);
    const d = only();
    expectContained(d);
    const i = d.argv.indexOf('--disallowedTools');
    expect(i).toBeGreaterThan(-1);
    expect(d.argv[i + 1].split(',')).toEqual(expect.arrayContaining(['Bash', 'Edit', 'Write', 'WebFetch']));
    expect(d.argv).toContain('--strict-mcp-config');
    expect(d.argv).not.toContain('--dangerously-skip-permissions');
    expect(d.argv[d.argv.indexOf('--permission-mode') + 1]).toBe('default');
  });

  it('codex one-shot: contained, read-only sandbox and approval never', async () => {
    const r = await runLocalAgent('codex', 'hello', { timeoutMs: 5000 });
    expect(r.ok).toBe(true);
    const d = only();
    expectContained(d);
    expect(d.argv[0]).toBe('exec');
    expect(d.argv[d.argv.indexOf('--sandbox') + 1]).toBe('read-only');
    expect(d.argv[d.argv.indexOf('-c') + 1]).toBe('approval_policy="never"');
    expect(d.argv.join(' ')).not.toMatch(/danger|full-auto|bypass/);
  });

  it('hermes one-shot: contained, and no --yolo without the operator opt-in', async () => {
    const r = await runLocalAgent('hermes', 'hello', { timeoutMs: 5000 });
    expect(r.ok).toBe(true);
    const d = only();
    expectContained(d);
    expect(d.argv).not.toContain('--yolo');
  });

  it('the worker pool never passes hermes --yolo, even with T3MP3ST_HERMES_YOLO=1', async () => {
    process.env.T3MP3ST_HERMES_YOLO = '1';
    const det = (id: LocalAgentId): AgentDetection => ({ id, label: id, vendor: 'x', bin: id, blurb: '', invokeHint: '', installed: id === 'hermes', authed: id === 'hermes', ready: id === 'hermes' });
    const pool = new WorkerPool({ admit: () => ({ allow: true }), deps: { detect: async () => (['claude', 'codex', 'hermes'] as LocalAgentId[]).map(det) } });
    const r = await pool.submit({ id: 'h', prompt: 'hello', timeoutMs: 5000 });
    expect(r.outcome).toBe('ok');
    const d = only();
    expectContained(d);
    expect(d.argv).not.toContain('--yolo');
  });

  it('the pool salvage (conclude) pass runs claude with no tools at all, stricter than the work pass', async () => {
    const det = (id: LocalAgentId): AgentDetection => ({ id, label: id, vendor: 'x', bin: id, blurb: '', invokeHint: '', installed: id === 'claude', authed: id === 'claude', ready: id === 'claude' });
    const pool = new WorkerPool({ admit: () => ({ allow: true }), salvage: { concludeTimeoutMs: 5000 }, deps: { detect: async () => (['claude', 'codex', 'hermes'] as LocalAgentId[]).map(det) } });
    const r = await pool.submit({ id: 's', prompt: 'HANG-NOW please', timeoutMs: 1000, validate: (s) => s.startsWith('[') });
    expect(r.history.map((h) => h.stage)).toEqual(['run', 'salvage']);
    const [work, conclude] = readDumps();
    expectContained(work);
    expectContained(conclude);
    const deny = (d: Dump): string[] => d.argv[d.argv.indexOf('--disallowedTools') + 1].split(',');
    expect(deny(work)).not.toContain('Read');
    expect(deny(conclude)).toEqual(expect.arrayContaining(['Read', 'Grep', 'Glob', 'Bash', 'WebFetch']));
  }, 15000);

  it('localAgentChat (the LLM backend) is contained the same way for claude and codex', async () => {
    await localAgentChat('claude', 'hello', { timeoutMs: 5000 });
    const c = only();
    expectContained(c);
    expect(c.argv).toContain('--disallowedTools');
    for (const d of readdirSync(dumps)) rmSync(join(dumps, d), { recursive: true, force: true });
    await localAgentChat('codex', 'hello', { timeoutMs: 5000 });
    const x = only();
    expectContained(x);
    expect(x.argv[x.argv.indexOf('--sandbox') + 1]).toBe('read-only');
    expect(x.argv).toContain('approval_policy="never"');
  });

  it('leastPrivilegeFlags never contains a bypass flag', () => {
    for (const id of ['claude', 'codex', 'hermes'] as LocalAgentId[]) {
      for (const p of ['work', 'conclude'] as const) expect(leastPrivilegeFlags(id, p).join(' ')).not.toMatch(/yolo|dangerously|bypass|full-auto|danger-full-access/);
    }
  });
});
